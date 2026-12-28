#!/usr/bin/env python3
"""Replay a bounded alert lookup and print diagnostics without event contents."""
import argparse
import asyncio
import hashlib
import json
import sys

sys.path.insert(0, "/opt/wazuh-ai")
from analyst import ClientSession, get_token, list_tools, streamablehttp_client
from known_activity import McpReadError, evidence_json, mcp_text, structured_document, structured_rows
from soc import CREDS


async def probe(args):
    token = await get_token(CREDS)
    async with streamablehttp_client(CREDS["mcp_url"], headers={"Authorization": "Bearer " + token},
                                     timeout=30) as streams:
        async with ClientSession(streams[0], streams[1]) as session:
            await session.initialize()
            tools = {tool.name: tool for tool in await list_tools(session)}
            for name in ("get_wazuh_alerts", "search_security_events"):
                query = {"agent_id": args.agent, "rule_id": args.rule,
                         "timestamp_start": args.start, "timestamp_end": args.end, "compact": False}
                if name == "search_security_events":
                    query["query"] = "*"
                definition = tools.get(name)
                required = {*query, "limit"}
                if not definition or not required.issubset(definition.inputSchema.get("properties", {})):
                    print(json.dumps({"tool": name, "status": "exact_query_unsupported"}), flush=True)
                    continue
                for limit in (50, 10, 1):
                    output = await asyncio.wait_for(session.call_tool(name, arguments={**query, "limit": limit}),
                                                    timeout=30)
                    payload = output.model_dump(mode="json", exclude_none=True)
                    diagnostic = {"tool": name, "limit": limit, "is_error": bool(payload.get("isError")),
                                  "raw_chars": len(evidence_json(payload))}
                    try:
                        raw = mcp_text(payload)
                        diagnostic.update(text_chars=len(raw),
                                          text_sha256=hashlib.sha256(raw.encode()).hexdigest())
                    except McpReadError:
                        pass
                    try:
                        groups, meta = structured_rows(name, structured_document(payload))
                        from mcp_results import inspect_payload
                        issues = inspect_payload(payload)[1]
                        diagnostic.update(status="partial_mcp" if issues else "ok", mcp_issues=issues,
                                          received=len(groups["events"]), **meta)
                    except McpReadError as error:
                        diagnostic.update(status=error.status, **error.diagnostic)
                    except (ValueError, KeyError, TypeError, AttributeError):
                        diagnostic.update(status="mcp_invalid_rows")
                    print(json.dumps(diagnostic), flush=True)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    for argument in ("agent", "rule", "start", "end"):
        parser.add_argument("--" + argument, required=True)
    try:
        asyncio.run(probe(parser.parse_args()))
    except Exception as error:
        print("Probe failed: " + type(error).__name__, file=sys.stderr)
        raise SystemExit(1)
