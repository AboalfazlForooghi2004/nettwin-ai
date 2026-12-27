"""Check an installed wheel's default MCP server through the real stdio client."""
from __future__ import annotations

import asyncio
import os
import sys

from mcp.client.session import ClientSession
from mcp.client.stdio import StdioServerParameters, stdio_client


async def scenario() -> None:
    env = {key: value for key, value in os.environ.items()
           if key not in {"NETTWIN_TOPOLOGY", "PYTHONPATH"}}
    params = StdioServerParameters(
        command=sys.executable, args=["-m", "nettwin.mcp_server"], env=env,
    )
    async with stdio_client(params, errlog=sys.stderr) as (read, write):
        async with ClientSession(read, write) as session:
            await session.initialize()
            tools = await session.list_tools()
            names = {tool.name for tool in tools.tools}
            assert {"diagnose_linux", "compare_linux_snapshots", "demo_multivendor"} <= names, names
            result = await session.call_tool("diagnose_linux", {
                "snapshot": {"schema_version": 1, "scope": "current-network-namespace",
                             "sections": {}},
                "source": "192.0.2.1", "destination": "198.51.100.2",
                "protocol": "tcp", "dport": 443,
            })
            assert not result.is_error, result
            assert result.structured_content["report"]["status"] == "incomplete", result
            demo = await session.call_tool("demo_multivendor", {"scenario": "route_removal"})
            assert not demo.is_error, demo
            assert demo.structured_content["report"]["hypothetical_after"]["path"]["status"] == "no_observed_route"
    print("Installed MCP stdio smoke passed")


if __name__ == "__main__":
    asyncio.run(asyncio.wait_for(scenario(), timeout=30))
