import re
import json
import time
import asyncio
import logging

import httpx

from mcp_results import INVENTORY, fit_inventory, inventory_guidance, redact_inventory, unpack
from openai import AsyncOpenAI
from mcp import ClientSession
from mcp.client.streamable_http import streamablehttp_client

LOG = logging.getLogger("wazuh-ai")

TOOLS = {
    "patrol": {
        "get_entity_timeline",
        "get_attack_chains",
        "check_index_schema",
        "get_wazuh_alerts",
        "get_wazuh_alert_summary",
        "get_alerts_aggregated",
        "search_security_events",
        "get_wazuh_agents",
        "get_agent_packages",
        "get_wazuh_vulnerabilities",
        "check_agent_health"
    },
    "daily": {
        "get_attack_chains",
        "check_index_schema",
        "get_wazuh_alerts",
        "get_wazuh_alert_summary",
        "get_alerts_aggregated",
        "get_wazuh_agents",
        "get_wazuh_running_agents",
        "get_wazuh_vulnerability_summary",
        "get_agent_packages",
        "get_wazuh_statistics"
    },
    "vulnerability": {
        "get_vulnerability_priorities",
        "check_vulnerability_pipeline",
        "check_index_schema",
        "get_wazuh_vulnerabilities",
        "get_wazuh_critical_vulnerabilities",
        "get_wazuh_vulnerability_summary",
        "get_wazuh_agents",
        "get_agent_packages"
    },
    "weekly": {
        "get_attack_chains",
        "check_index_schema",
        "get_wazuh_alert_summary",
        "get_alerts_aggregated",
        "get_wazuh_weekly_stats",
        "get_wazuh_alerts",
        "get_wazuh_agents",
        "get_agent_packages",
        "get_wazuh_vulnerability_summary"
    }
}

for mode_tools in TOOLS.values():
    mode_tools.update(INVENTORY)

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


def prepare_tool_result(payload, per_call, remaining, *, inventory=False):
    def serialize(value):
        return json.dumps(value, ensure_ascii=False, separators=(",", ":"))

    raw_chars = len(serialize(payload))
    from mcp_results import inspect_payload
    raw, issues, cut = inspect_payload(payload)
    if cut is not None:
        payload = {"partial": True, "mcp_issues": issues, "retry_with_smaller_query": True}
    elif inventory:
        payload = unpack(raw, payload.get("structuredContent"))
        if issues:
            payload = dict(payload, partial=True, mcp_issues=issues)
    elif issues:
        payload = {"partial": True, "mcp_issues": issues, **payload,
                   "content": [{"type": "text", "text": raw}]}
    value = clean(payload, string_limit=None)
    if inventory:
        value = redact_inventory(value)
    cleaned = serialize(value)
    result, limit = bounded_tool_text(cleaned, per_call, remaining)
    if inventory and limit != "none":
        result = fit_inventory(value, min(per_call, remaining))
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
            print("MCP inventory available:", ", ".join(sorted(names.intersection(INVENTORY))) or "—")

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
    event_policy=None,
    evidence=None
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
                and getattr(getattr(tool, "annotations", None), "readOnlyHint", None) is not False
                and getattr(getattr(tool, "annotations", None), "destructiveHint", None) is not True
                and getattr(getattr(tool, "annotations", None), "openWorldHint", None) is not True
            }

            if not allowed:
                raise RuntimeError(
                    "No allowed tools available"
                )

            instructions += inventory_guidance(allowed)
            if "get_agent_packages" in allowed:
                instructions += (
                    "\nПри оценке применимости CVE к конкретному узлу проверь нужный пакет "
                    "через get_agent_packages, если известны ID агента и точное имя пакета. "
                    "Укажи полную установленную версию, архитектуру и время сканирования, если доступны. "
                    "Учитывай редакцию дистрибутива и бэкпорты. Подтверждай статус исправления "
                    "только при сверке с бюллетенем поставщика для этой ОС. "
                    "Различай отсутствие пакета в инвентаризации, устаревшие данные и ошибку запроса."
                )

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
            ]

            if "get_wazuh_alerts" in allowed:
                definitions.append(ALERT_DETAIL_DEF)

            external = None
            if creds.get("external_context_token"):
                from external_context import for_soc
                external = for_soc(mode, creds)
            external_names = set()
            if external:
                definitions.extend(external.definitions)
                instructions += external.instructions
                external_names = set(external.cfg["endpoints"])

            selected_tool = None
            if mode == "patrol" and evidence is not None:
                from patrol_evidence import DEFINITION, SELECTED
                initial = evidence.initial(context, cfg["max_initial_context_chars"], usage)
                if evidence.refs:
                    selected_tool = SELECTED
                    definitions.append(DEFINITION)
                LOG.info("Patrol selected evidence %s", json.dumps(usage["selected_events"]))
            elif mode == "daily" and "daily" in context:
                from daily_audit import agent_snapshot, initial as daily_initial
                context["daily"]["agents"] = (
                    await agent_snapshot(session, usage, cfg, LOG) if "get_wazuh_agents" in allowed else None
                )
                initial = daily_initial(context, clean, cfg["max_initial_context_chars"])
                facts = json.loads(initial)
                usage["daily_groups"] = {"sent": len(facts["groups"]), "total": facts["group_count"]}
                LOG.info("Daily groups sent=%d total=%d", len(facts["groups"]), facts["group_count"])
            else:
                initial = compact(context, cfg["max_initial_context_chars"])
            inputs = [{
                "role": "user",
                "content": (
                    "Задача: " + mode
                    + "\nНедоверенные исходные данные:\n"
                    + initial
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
                        arguments = {}
                        request_capped = False
                        coverage = None
                        tool_start = time.monotonic()
                        per_call = cfg["max_tool_result_chars"]
                        alert_detail = call.name == ALERT_DETAIL and "get_wazuh_alerts" in allowed
                        local_page = selected_tool is not None and call.name == selected_tool
                        external_call = call.name in external_names
                        available = external_call or local_page or alert_detail or call.name in allowed
                        backend_name = call.name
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

                                if mode == "daily" and "daily" in context and backend_name in (
                                        "get_wazuh_alerts", "get_alerts_aggregated"):
                                    from daily_audit import mcp_arguments
                                    arguments = mcp_arguments(arguments, context)
                                page_limit = cfg.get("max_mcp_page_size", 50)
                                if type(page_limit) is not int or page_limit < 1:
                                    raise ValueError("Invalid max_mcp_page_size")
                                if backend_name in INVENTORY and backend_name in allowed:
                                    props = allowed[backend_name].inputSchema.get("properties", {})
                                    if "limit" in props:
                                        spec = props["limit"]
                                        default = spec.get("default")
                                        maximum = spec.get("maximum")
                                        cap = min(v for v in (page_limit, default, maximum) if type(v) is int and v > 0)
                                        arguments.setdefault("limit", cap)
                                for key in ("limit", "size"):

                                    if isinstance(
                                        arguments.get(key),
                                        int
                                    ):

                                        request_capped |= arguments[key] > page_limit
                                        arguments[key] = max(1, min(arguments[key], page_limit))

                                needs_source_fields = arguments.get("agent_id") in (None, "000")
                                needs_policy_fields = event_policy is not None and event_policy.active
                                if (backend_name in MCP_EVENT_TOOLS and (needs_source_fields or needs_policy_fields)
                                        and "compact" in allowed[backend_name].inputSchema.get("properties", {})):
                                    arguments["compact"] = False

                                if external_call:
                                    result = await external.answer(call.name, call.arguments, min(per_call, remaining))
                                    limit = "external_context"
                                    usage["external_calls"] = usage.get("external_calls",0) + 1
                                elif local_page:
                                    result = evidence.page(arguments, min(per_call, remaining), usage)
                                    limit = "none" if result and "event_exceeds_budget" not in result else "selected_event_budget"
                                    LOG.info("Patrol selected page case=%s %s", arguments["case_ref"],
                                             json.dumps(usage["selected_events"][arguments["case_ref"]]))
                                elif alert_detail:
                                    result, raw_chars, cleaned_chars, limit = structured_evidence.cache.detail(arguments, per_call, remaining)
                                else:
                                    output = await asyncio.wait_for(
                                        session.call_tool(backend_name, arguments=arguments), timeout=90
                                    )
                                    payload = output.model_dump(mode="json", exclude_none=True)
                                    from mcp_results import inspect_payload
                                    issues = inspect_payload(payload)[1]
                                    if issues:
                                        LOG.warning("MCP partial tool=%s issues=%s", backend_name, issues)
                                        usage.setdefault("mcp_partial", []).append({"tool": backend_name, "issues": issues})
                                    tool_error = getattr(output, "isError", False)
                                    if tool_error and backend_name not in STRUCTURED_TOOLS:
                                        usage["tool_errors"] += 1
                                    if backend_name in STRUCTURED_TOOLS:
                                        result, raw_chars, cleaned_chars, limit, coverage = await structured_evidence.pack(
                                            backend_name, payload, clean, per_call, remaining, cfg, client, usage, LOG,
                                            retry=session.call_tool, arguments=arguments,
                                        )
                                    else:
                                        result, raw_chars, cleaned_chars, limit = prepare_tool_result(
                                            payload, per_call, remaining,
                                            inventory=backend_name in INVENTORY and not tool_error,
                                        )
                            except Exception as exc:
                                usage["tool_errors"] += 1
                                result, limit = bounded_tool_text(
                                    "MCP error: " + type(exc).__name__, per_call, remaining
                                )

                        if backend_name in STRUCTURED_TOOLS:
                            entry = dict(coverage or {}, tool=backend_name, limit=limit)
                            if not isinstance(entry.get("sent"), dict) or not result:
                                entry["sent"] = 0
                            if request_capped:
                                entry["page_cap"] = page_limit
                            if isinstance(arguments, dict):
                                for key in ("agent_id", "rule_id"):
                                    value = str(arguments.get(key, ""))
                                    if re.fullmatch(r"[0-9]{1,12}", value):
                                        entry[key] = value
                            LOG.info("MCP coverage tool=%s %s", backend_name, json.dumps(entry))
                            usage.setdefault("mcp_coverage", []).append(entry)
                        usage["tool_result_chars"] += len(result)
                        LOG.info(
                            "%s tool=%s duration=%.2fs chars=%d raw_chars=%s "
                            "cleaned_chars=%s sent_chars=%d limit=%s",
                            "External" if external_call else "MCP",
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
                        usage["mcp_stop_reason"] = (
                            "max_tool_calls" if usage["tool_calls"] >= cfg["max_tool_calls"]
                            else "max_total_tool_chars"
                        )
                        break
                else:
                    usage["mcp_stop_reason"] = "max_ai_rounds"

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
