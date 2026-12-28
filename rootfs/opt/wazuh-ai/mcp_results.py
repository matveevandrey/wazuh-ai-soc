"""MCP 5.3 completeness trailer. Never interpret text inside an encoded field as a notice."""
import json
import re

MARKER = "\n\n[Result completeness: PARTIAL]"
CUT = re.compile(r"(?m)^- response: cut at ([0-9,]+) characters\b")
OLD = re.compile(r"\n\n\[Truncated: the result exceeded ([0-9,]+) characters\.")


class Truncated(ValueError):
    truncated = True


def split(text):
    """Return document, bounded issue codes, and the optional response cut size."""
    body, sep, note = text.replace("\r\n", "\n").partition(MARKER)
    cut = CUT.search(note) if sep else OLD.search(body)
    if cut or body.rstrip().endswith("\n\n[Truncated]"):
        body = body.split("\n\n[Truncated]", 1)[0].split("\n\n[Truncated:", 1)[0]
        return body, ["response_cut"], int(cut[1].replace(",", "")) if cut else 0
    if not sep:
        return body, [], None
    # Diagnostics can contain URLs, query text and credentials. Only pass known categories.
    issues = [key for key, pattern in (
        ("timeout", "timed out|timeout"), ("shards", "shard"),
        ("mapping", "mapped|mapping|indices match"), ("manager", "manager|failed_items"),
        ("feed", "epss|kev|feed"), ("indexer", "indexer"),
    ) if re.search(pattern, note, re.I)]
    return body, issues or ["missing_data"], None


def inspect_payload(payload):
    parts = payload.get("content") or []
    text = "\n".join(p.get("text", "") for p in parts if isinstance(p, dict) and p.get("type") == "text")
    return split(text)


def unpack(text, structured=None):
    raw, issues, cut = split(text)
    if cut is not None:
        raise Truncated("MCP truncated the result")
    value = structured
    if value is None:
        raw = raw.strip().lstrip("\ufeff")
        if not raw.startswith(("{", "[")):
            label, newline, body = raw.partition("\n")
            if newline and label.rstrip().endswith(":"):
                raw = body.strip()
        if raw.startswith("GCF profile=generic"):
            from gcf import decode_generic
            value = decode_generic(raw)
        else:
            value = json.loads(raw)
    if issues:
        if not isinstance(value, dict):
            value = {"data": value}
        value = dict(value, partial=True, mcp_issues=issues)
    return value


def decode_reply(reply):
    if getattr(reply, "isError", False):
        raise ValueError("MCP tool error")
    text = "\n".join(p.text for p in getattr(reply, "content", ()) or () if getattr(p, "type", "text") == "text")
    return unpack(text, getattr(reply, "structuredContent", None))
