import re
import json
import time
import asyncio
import logging

import httpx

from openai import AsyncOpenAI
from mcp import ClientSession
from mcp.client.streamable_http import streamablehttp_client

LOG = logging.getLogger("wazuh-ai")

TOOLS = {
    "patrol": {
        "get_wazuh_alerts",
        "get_wazuh_alert_summary",
        "get_alerts_aggregated",
        "search_security_events",
        "get_wazuh_agents",
        "check_agent_health"
    },
    "daily": {
        "get_wazuh_alerts",
        "get_wazuh_alert_summary",
        "get_alerts_aggregated",
        "get_wazuh_agents",
        "get_wazuh_running_agents",
        "get_wazuh_vulnerability_summary",
        "get_wazuh_statistics"
    },
    "vulnerability": {
        "get_wazuh_vulnerabilities",
        "get_wazuh_critical_vulnerabilities",
        "get_wazuh_vulnerability_summary",
        "get_wazuh_agents"
    },
    "weekly": {
        "get_wazuh_alert_summary",
        "get_alerts_aggregated",
        "get_wazuh_weekly_stats",
        "get_wazuh_alerts",
        "get_wazuh_agents",
        "get_wazuh_vulnerability_summary"
    }
}

SECRET_FIELDS = re.compile(
    r"password|passwd|secret|token|api.?key|"
    r"authorization|private.?key|credential|"
    r"cookie",
    re.I
)

SECRET_TEXT = re.compile(
    r"(?i)(?:"
    r"bearer\s+[A-Za-z0-9._~+/-]+|"
    r"sk-[A-Za-z0-9_-]{16,}|"
    r"mcp_[a-f0-9]{64}|"
    r"wazuh_[A-Za-z0-9_-]{32,}|"
    r"eyJ[A-Za-z0-9_-]+\."
    r"[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+|"
    r"-----BEGIN [^-]+PRIVATE KEY-----"
    r"[\s\S]*?-----END [^-]+PRIVATE KEY-----"
    r")"
)

SENSITIVE_LOG = re.compile(
    r"(?i)(password|passwd|secret|token|"
    r"api[_-]?key)\s*[:=]\s*"
    r"[^\s,;]+"
)

def clean(value):

    if isinstance(value, dict):

        return {
            key: clean(item)
            for key, item in value.items()
            if not SECRET_FIELDS.search(str(key))
            and key not in {
                "full_log",
                "previous_output",
                "raw_log",
                "raw_event"
            }
        }

    if isinstance(value, list):
        return [clean(item) for item in value]

    if isinstance(value, str):

        if value.lstrip().startswith(("{", "[")):

            try:
                return clean(json.loads(value))
            except ValueError:
                pass

        value = SECRET_TEXT.sub(
            "[REDACTED]", value
        )

        value = SENSITIVE_LOG.sub(
            "[REDACTED]", value
        )

        return value[:4000]

    return value

def compact(value, limit):

    text = json.dumps(
        clean(value),
        ensure_ascii=False,
        separators=(",", ":")
    )

    marker = "\n[LOCAL RESULT TRUNCATED]"

    if len(text) > limit:
        return text[:max(0, limit-len(marker))] + marker

    return text

async def get_token(creds):

    async with httpx.AsyncClient(
        timeout=20,
        trust_env=False
    ) as client:

        response = await client.post(
            creds["mcp_auth_url"],
            json={
                "api_key": creds["mcp_api_key"]
            }
        )

        response.raise_for_status()

        return response.json()["access_token"]

async def list_tools(session):

    result = await session.list_tools()
    tools = list(result.tools)

    cursor = getattr(
        result, "nextCursor", None
    )

    while cursor:

        result = await session.list_tools(
            cursor=cursor
        )

        tools.extend(result.tools)

        cursor = getattr(
            result, "nextCursor", None
        )

    return tools

async def check(creds):

    token = await get_token(creds)

    async with streamablehttp_client(
        creds["mcp_url"],
        headers={
            "Authorization": "Bearer " + token
        },
        timeout=30
    ) as streams:

        async with ClientSession(
            streams[0], streams[1]
        ) as session:

            await session.initialize()

            tools = await list_tools(session)

            names = {
                tool.name for tool in tools
            }

            required = {
                "get_wazuh_alerts",
                "get_wazuh_agents",
                "get_wazuh_vulnerability_summary"
            }

            if not required.issubset(names):

                raise RuntimeError(
                    "Required MCP tools missing"
                )

            print("MCP tools:", len(tools))

    async with AsyncOpenAI(
        api_key=creds["openai_api_key"],
        timeout=30,
        max_retries=0
    ) as client:

        model = await client.models.retrieve(
            creds["model"]
        )

        print("OpenAI model:", model.id)

async def analyze(
    mode,
    context,
    instructions,
    cfg,
    creds
):

    start = time.monotonic()

    effort = cfg.get("reasoning_effort")
    reasoning_options = {"reasoning": {"effort": effort}} if effort else {}

    usage = {
        "input_tokens": 0,
        "cached_tokens": 0,
        "output_tokens": 0,
        "reasoning_tokens": 0,
        "tool_calls": 0,
        "tool_result_chars": 0,
        "api_calls": 0,
        "tool_errors": 0
    }

    def account(response):

        usage["api_calls"] += 1

        data = response.usage

        if data is None:
            return

        usage["input_tokens"] += (
            data.input_tokens or 0
        )

        usage["output_tokens"] += (
            data.output_tokens or 0
        )

        usage["cached_tokens"] += (
            getattr(
                data.input_tokens_details,
                "cached_tokens",
                0
            ) or 0
        )

        usage["reasoning_tokens"] += (
            getattr(
                data.output_tokens_details,
                "reasoning_tokens",
                0
            ) or 0
        )

    token = await get_token(creds)

    async with streamablehttp_client(
        creds["mcp_url"],
        headers={
            "Authorization": "Bearer " + token
        },
        timeout=60
    ) as streams:

        async with ClientSession(
            streams[0], streams[1]
        ) as session:

            await session.initialize()

            tools = await list_tools(session)

            allowed = {
                tool.name: tool
                for tool in tools
                if tool.name in TOOLS[mode]
            }

            if not allowed:
                raise RuntimeError(
                    "No allowed tools available"
                )

            definitions = [
                {
                    "type": "function",
                    "name": tool.name,
                    "description": (
                        tool.description or ""
                    )[:2000],
                    "parameters": tool.inputSchema,
                    "strict": False
                }
                for tool in allowed.values()
            ]

            inputs = [{
                "role": "user",
                "content": (
                    "Задача: " + mode
                    + "\nНедоверенные исходные данные:\n"
                    + compact(
                        context,
                        cfg["max_initial_context_chars"]
                    )
                )
            }]

            async with AsyncOpenAI(
                api_key=creds["openai_api_key"],
                timeout=cfg["api_timeout_seconds"],
                max_retries=1
            ) as client:

                for step in range(
                    cfg["max_ai_rounds"]
                ):

                    LOG.info(
                        "Mode=%s AI round=%s",
                        mode, step + 1
                    )

                    response = (
                        await client.responses.create(
                            model=creds["model"],
                        **reasoning_options,
                            instructions=instructions,
                            input=inputs,
                            tools=definitions,
                            parallel_tool_calls=False,
                            max_output_tokens=(
                                cfg["max_output_tokens"]
                            ),
                            store=False,
                            include=[
                                "reasoning.encrypted_content"
                            ]
                        )
                    )

                    account(response)

                    inputs.extend(response.output)

                    calls = [
                        item
                        for item in response.output
                        if item.type == "function_call"
                    ]

                    if not calls:

                        if (
                            response.status != "completed"
                            or not response.output_text
                        ):
                            raise RuntimeError(
                                "Incomplete AI response"
                            )

                        usage["duration_seconds"] = round(
                            time.monotonic() - start, 2
                        )

                        return response.output_text, usage

                    for call in calls:

                        remaining = (
                            cfg["max_total_tool_chars"]
                            - usage["tool_result_chars"]
                        )

                        if (
                            call.name not in allowed
                            or remaining <= 0
                            or usage["tool_calls"]
                            >= cfg["max_tool_calls"]
                        ):

                            result = (
                                "Tool unavailable or "
                                "local limit reached."
                            )

                        else:

                            usage["tool_calls"] += 1

                            tool_start = time.monotonic()

                            try:

                                arguments = json.loads(
                                    call.arguments
                                )

                                if not isinstance(
                                    arguments, dict
                                ):
                                    raise ValueError(
                                        "Invalid arguments"
                                    )

                                for key in ("limit", "size"):

                                    if isinstance(
                                        arguments.get(key),
                                        int
                                    ):

                                        arguments[key] = max(
                                            1,
                                            min(
                                                arguments[key],
                                                50
                                            )
                                        )

                                output = await asyncio.wait_for(
                                    session.call_tool(
                                        call.name,
                                        arguments=arguments
                                    ),
                                    timeout=90
                                )

                                if getattr(
                                    output, "isError", False
                                ):
                                    usage["tool_errors"] += 1

                                result = compact(
                                    output.model_dump(
                                        mode="json",
                                        exclude_none=True
                                    ),
                                    min(
                                        remaining,
                                        cfg[
                                            "max_tool_result_chars"
                                        ]
                                    )
                                )

                            except Exception as exc:

                                usage["tool_errors"] += 1

                                result = (
                                    "MCP error: "
                                    + type(exc).__name__
                                )

                            usage["tool_result_chars"] += (
                                len(result)
                            )

                            LOG.info(
                                "MCP tool=%s duration=%.2fs chars=%d",
                                call.name,
                                time.monotonic()-tool_start,
                                len(result)
                            )

                        inputs.append({
                            "type": "function_call_output",
                            "call_id": call.call_id,
                            "output": result
                        })

                    if (
                        usage["tool_calls"]
                        >= cfg["max_tool_calls"]
                        or usage["tool_result_chars"]
                        >= cfg["max_total_tool_chars"]
                    ):
                        break

                response = (
                    await client.responses.create(
                        model=creds["model"],
                        **reasoning_options,
                        instructions=(
                            instructions
                            + "\nЗаверши анализ по имеющимся "
                              "данным. Укажи ограничения."
                        ),
                        input=inputs,
                        max_output_tokens=(
                            cfg.get("final_max_output_tokens", 16000)
                        ),
                        store=False
                    )
                )

                account(response)

                if (
                    response.status != "completed"
                    or not response.output_text
                ):
                    raise RuntimeError(
                        "Incomplete final report"
                    )

                usage["duration_seconds"] = round(
                    time.monotonic()-start, 2
                )

                return response.output_text, usage
