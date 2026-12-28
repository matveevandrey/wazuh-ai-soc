"""Shared admission control for the existing gateway's read-only MCP clients."""
import asyncio
from datetime import timezone
from email.utils import parsedate_to_datetime
import json
import logging
import time

LOG = logging.getLogger("wazuh-mcp-gateway.telegram")
THROTTLED = -32029


def retry_seconds(value, fallback):
    try:
        if value and value.strip().isdigit():
            return max(1, int(value))
        date = parsedate_to_datetime(value or "")
        if date.tzinfo is None:
            date = date.replace(tzinfo=timezone.utc)
        return max(1, date.timestamp() - time.time())
    except (ValueError, TypeError, OverflowError, OSError):
        return fallback


def read_rate(cfg):
    return min(cfg["requests_per_minute"], cfg["upstream_requests_per_minute"])


class Gate:
    """One event loop. Recheck after each sleep in case another worker received 429."""
    def __init__(self):
        self.resume = self.next_start = 0.0

    async def acquire(self, rate, deadline):
        while True:
            now = time.monotonic()
            start = max(self.resume, self.next_start, now)
            if start >= deadline:
                return False
            if start == now:
                self.next_start = now + 60 / rate
                return True
            await asyncio.sleep(start - now)

    def pause(self, seconds):
        self.resume = max(self.resume, time.monotonic() + seconds)


GATE = Gate()


def client_factory(cfg, dialog_id):
    def factory(headers=None, timeout=None, auth=None, **options):
        import httpx

        class Client(httpx.AsyncClient):
            async def send(self, request, **kwargs):
                # A POST rejected by the HTTP middleware never reaches the MCP tool.
                # Give the SDK a correlated JSON-RPC error instead of killing its
                # stream task group and all other in-flight requests.
                response = await super().send(request, **kwargs)
                if response.status_code != 429 or request.method != "POST":
                    return response
                delay = retry_seconds(response.headers.get("Retry-After"), cfg["retry_after_seconds"])
                GATE.pause(delay)
                LOG.warning("Telegram MCP throttle dialog=%s status=429 retry_after=%.2f", dialog_id, delay)
                body = json.loads(request.content)
                if not isinstance(body, dict):
                    return response
                if "id" not in body:
                    # Only the SDK's initial handshake notification can be replayed.
                    if body.get("method") == "notifications/initialized" and cfg["max_retries"]:
                        await response.aclose()
                        await GATE.acquire(read_rate(cfg), float("inf"))
                        return await super().send(request, **kwargs)
                    return response
                await response.aclose()
                return httpx.Response(200, request=request, json={
                    "jsonrpc": "2.0", "id": body["id"],
                    "error": {"code": THROTTLED, "message": "HTTP 429", "data": {"retry_after": delay}},
                })

        return Client(headers=headers, timeout=timeout, auth=auth, follow_redirects=False, **options)
    return factory


class LimitedSession:
    """Queue waits are outside per-attempt timeouts, inside the dialog deadline."""
    def __init__(self, session, cfg, dialog_id, gate=None):
        self.session, self.cfg, self.dialog_id, self.gate = session, cfg, dialog_id, gate or GATE
        self.attempts = 0
        self.timeout = cfg["request_timeout_seconds"]
        self.deadline = time.monotonic() + self.timeout

    async def request(self, operation, timeout, deadline):
        for attempt in range(self.cfg["max_retries"] + 1):
            if not await self.gate.acquire(read_rate(self.cfg), deadline):
                if self.gate.resume >= deadline:
                    raise Throttled()
                raise AdmissionDeadline()
            try:
                self.attempts += 1
                return await asyncio.wait_for(operation(), min(timeout, deadline - time.monotonic()))
            except Exception as exc:
                error = getattr(exc, "error", None)
                if getattr(error, "code", None) != THROTTLED:
                    raise
                if attempt >= self.cfg["max_retries"]:
                    raise Throttled() from None
                LOG.info("Telegram MCP retry dialog=%s retry=%d reason=http_429", self.dialog_id, attempt+1)
        raise Throttled()

    async def list_tools(self, **kwargs):
        return await self.request(lambda: self.session.list_tools(**kwargs), self.timeout, self.deadline)

    async def read(self, name, args, timeout, deadline):
        return await self.request(lambda: self.session.call_tool(name, arguments=args), timeout, deadline)


class AdmissionDeadline(Exception):
    """No slot before the local phase deadline, independent of upstream HTTP status."""


class Throttled(Exception):
    """Retry budget or time left for admission exhausted."""
