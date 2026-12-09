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

def clean(value, *, string_limit=4000):

    if isinstance(value, dict):

        return {
            key: clean(item, string_limit=string_limit)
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
        return [clean(item, string_limit=string_limit) for item in value]

    if isinstance(value, str):

        if value.lstrip().startswith(("{", "[")):

            try:
                return clean(json.loads(value), string_limit=string_limit)
            except ValueError:
                pass

        # MCP tools can return a label followed by a formatted JSON document.
        if string_limit is None:
            label, newline, body = value.partition("\n")
            if newline and label.endswith(":") and body.lstrip().startswith(("{", "[")):
                try:
                    parsed = json.loads(body)
                except ValueError:
                    pass
                else:
                    value = label + newline + json.dumps(
                        clean(parsed, string_limit=None), ensure_ascii=False, separators=(",", ":")
                    )

        value = SECRET_TEXT.sub(
            "[REDACTED]", value
        )

        value = SENSITIVE_LOG.sub(
            "[REDACTED]", value
        )

        return value[:string_limit]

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

def bounded_tool_text(text, per_call, remaining):
    cap = max(0, min(per_call, remaining))
    if len(text) <= cap:
        return text, "none"
    limits = []
    if per_call <= remaining:
        limits.append("max_tool_result_chars")
    if remaining <= per_call:
        limits.append("max_total_tool_chars")
    marker = "\n[LOCAL RESULT TRUNCATED]"
    if cap < len(marker):
        return text[:cap], "+".join(limits)
    return text[:cap-len(marker)] + marker, "+".join(limits)


def prepare_tool_result(payload, per_call, remaining):
    def serialize(value):
        return json.dumps(value, ensure_ascii=False, separators=(",", ":"))

    raw_chars = len(serialize(payload))
    cleaned = serialize(clean(payload, string_limit=None))
    result, limit = bounded_tool_text(cleaned, per_call, remaining)
    return result, raw_chars, len(cleaned), limit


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
    creds,
    *,
    event_policy=None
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

            from known_activity import AUTH_TOOL, auth_arguments, auth_definition, auth_windows
            windows = auth_windows(mode, context)
            auth_only = bool(windows) and all(
                c.get("rule_id") == "auth_correlation" for c in context["candidates"]
            )
            if windows:
                backend = allowed.get("get_wazuh_alerts")
                required = {"agent_id", "timestamp_start", "timestamp_end", "rule_groups", "compact", "limit"}
                if not backend or not required.issubset(backend.inputSchema.get("properties", {})):
                    LOG.warning("Scoped authentication evidence unavailable: missing MCP filters")
                    windows = {}
                    instructions += "\nИнструмент проверки auth_correlation недоступен. Отметь эти группы непроверенными."

            if not allowed:
                raise RuntimeError(
                    "No allowed tools available"
                )

            from known_activity import AuthEvidence, AUTH_DETAIL, AUTH_DETAIL_DEF
            evidence = AuthEvidence()
            from known_activity import StructuredEvidence, STRUCTURED_TOOLS, ALERT_DETAIL, ALERT_DETAIL_DEF
            from known_activity import MCP_EVENT_TOOLS
            from known_activity import SYSLOG_REPORT_GUIDANCE
            structured_evidence = StructuredEvidence(event_policy)
            instructions += SYSLOG_REPORT_GUIDANCE
            instructions += ("\nskipped_by_policy — записи MCP, исключённые профилем. "
                             "Агрегаты Wazuh включают их в общий объём.")
            instructions += ("\nВ структурном ответе MCP received — полученные строки, sent — переданные строки. "
                             "total_matches/total_alerts относятся ко всему запросу. Не суммируй разные группировки. "
                             "При partial_mcp доступны только целые записи из неполного ответа, total_matches может быть неизвестен. "
                             "При recovered_mcp выборка ограничена request_limit. "
                             "Для существенной детали карточки используй get_alert_event_detail с ref и path.")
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
                if not auth_only
            ]
            if windows:
                definitions.append(auth_definition(windows))
                definitions.append(AUTH_DETAIL_DEF)

            if not auth_only and "get_wazuh_alerts" in allowed:
                definitions.append(ALERT_DETAIL_DEF)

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

                        raw_chars = cleaned_chars = None
                        tool_start = time.monotonic()
                        per_call = cfg["max_tool_result_chars"]
                        scoped = bool(windows) and call.name == AUTH_TOOL
                        detail = bool(windows) and call.name == AUTH_DETAIL
                        available = scoped or detail or (not auth_only and call.name in allowed)
                        alert_detail = call.name == ALERT_DETAIL and not auth_only and "get_wazuh_alerts" in allowed
                        available = available or alert_detail
                        backend_name = "get_wazuh_alerts" if scoped else call.name
                        if (
                            not available
                            or remaining <= 0
                            or usage["tool_calls"]
                            >= cfg["max_tool_calls"]
                        ):

                            if not available:
                                limit = "tool_unavailable"
                            elif remaining <= 0:
                                limit = "max_total_tool_chars"
                            else:
                                limit = "max_tool_calls"
                            result, size_limit = bounded_tool_text(
                                "Tool unavailable or local limit reached.", per_call, remaining
                            )
                            if size_limit != "none" and size_limit != limit:
                                limit += "+" + size_limit
                        else:
                            usage["tool_calls"] += 1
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

                                if scoped:
                                    arguments = auth_arguments(arguments, windows)
                                    LOG.info("Auth evidence agent=%s group=%s start=%s end=%s",
                                             arguments["agent_id"], arguments["rule_groups"][0],
                                             arguments["timestamp_start"], arguments["timestamp_end"])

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

                                needs_source_fields = arguments.get("agent_id") in (None, "000")
                                needs_policy_fields = event_policy is not None and event_policy.active
                                if (backend_name in MCP_EVENT_TOOLS and (needs_source_fields or needs_policy_fields)
                                        and "compact" in allowed[backend_name].inputSchema.get("properties", {})):
                                    arguments["compact"] = False

                                if alert_detail:
                                    result, raw_chars, cleaned_chars, limit = structured_evidence.cache.detail(arguments, per_call, remaining)
                                elif detail:
                                    result, raw_chars, cleaned_chars, limit = evidence.detail(arguments, per_call, remaining)
                                else:
                                    output = await asyncio.wait_for(
                                        session.call_tool(backend_name, arguments=arguments), timeout=90
                                    )
                                    payload = output.model_dump(mode="json", exclude_none=True)
                                    tool_error = getattr(output, "isError", False)
                                    if tool_error and (scoped or backend_name not in STRUCTURED_TOOLS):
                                        usage["tool_errors"] += 1
                                    if scoped:
                                        result, raw_chars, cleaned_chars, limit = evidence.receive(
                                            payload, arguments, clean, per_call, remaining, event_policy
                                        )
                                        if limit == "unreadable_mcp" and not getattr(output, "isError", False):
                                            usage["tool_errors"] += 1
                                    elif backend_name in STRUCTURED_TOOLS:
                                        result, raw_chars, cleaned_chars, limit, coverage = await structured_evidence.pack(
                                            backend_name, payload, clean, per_call, remaining, cfg, client, usage, LOG,
                                            retry=session.call_tool, arguments=arguments,
                                        )
                                        LOG.info("MCP coverage tool=%s %s", backend_name, json.dumps(coverage))
                                        usage.setdefault("mcp_coverage", []).append(dict(tool=backend_name, **coverage))
                                    else:
                                        result, raw_chars, cleaned_chars, limit = prepare_tool_result(
                                            payload, per_call, remaining
                                        )
                            except Exception as exc:
                                usage["tool_errors"] += 1
                                result, limit = bounded_tool_text(
                                    "MCP error: " + type(exc).__name__, per_call, remaining
                                )

                        if scoped or detail:
                            usage["auth_evidence"] = evidence.summary()
                            LOG.info("Auth evidence coverage %s", json.dumps(usage["auth_evidence"]))
                        usage["tool_result_chars"] += len(result)
                        LOG.info(
                            "MCP tool=%s duration=%.2fs chars=%d raw_chars=%s "
                            "cleaned_chars=%s sent_chars=%d limit=%s",
                            backend_name if available else "unavailable",
                            time.monotonic()-tool_start, len(result),
                            raw_chars, cleaned_chars, len(result), limit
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
