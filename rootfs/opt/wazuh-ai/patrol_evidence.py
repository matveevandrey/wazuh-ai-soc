"""Per-run, read-only view of the exact post-policy patrol selection."""
from collections import Counter
import json
import tempfile
from urllib.parse import urlsplit

from known_activity import evidence_json, field, instant, syslog_origin, windows_card, windows_error_pair

SELECTED = "get_selected_events"
DEFINITION = {
    "type": "function", "name": SELECTED, "strict": True,
    "description": "Read the next page of selected, cleaned alerts for one patrol candidate. Start at offset 0 or next_offset.",
    "parameters": {"type": "object", "additionalProperties": False, "properties": {
        "case_ref": {"type": "string"}, "offset": {"type": "integer", "minimum": 0}
    }, "required": ["case_ref", "offset"]},
}


def card(event):
    # No raw messages, previous_output, URL queries or arbitrary fields.
    fields = {
        "id": "id", "at": "timestamp", "src": "data.srcip", "dst": "data.dstip",
        "user": "data.srcuser", "target": "data.dstuser", "protocol": "data.protocol",
        "data_id": "data.id", "channel": "data.win.system.channel",
        "provider": "data.win.system.providerName", "event": "data.win.system.eventID",
        "record": "data.win.system.eventRecordID", "process": "data.win.eventdata.image",
        "cve": "data.vulnerability.cve", "vulnerability_status": "data.vulnerability.status",
        "package": "data.vulnerability.package.name", "version": "data.vulnerability.package.version",
        "condition": "data.vulnerability.package.condition",
    }
    out = {k: v[:200] for k, path in fields.items() if (v := field(event, path))}
    if pair := windows_error_pair(event):
        out["operation"], out["code"] = pair
    if detail := windows_card(event):
        out["windows"] = detail
    if origin := syslog_origin(event):
        out["syslog"] = origin
    url = field(event, "data.url") or field(event, "url.original") or field(event, "data.request_uri")
    if url:
        try:
            out["path"] = urlsplit(url).path[:200]
        except ValueError:
            pass
    return out


class SelectedEvents:
    def __init__(self, clean):
        self.clean = clean
        self.stream = tempfile.SpooledTemporaryFile(max_size=1024 * 1024)
        self.index = {}
        self.refs = {}
        self.kept_ids = set()

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        self.stream.close()

    def add(self, key, events, ids):
        positions, signatures, sources = [], Counter(), Counter()
        for event in sorted(events, key=lambda e: instant(e["timestamp"]), reverse=True):
            row = self.clean(card(event))
            if row.get("src"):
                sources[row["src"]] += 1
            if row.get("provider"):
                signature = tuple(str(row.get(k, "")) for k in ("provider", "event", "operation", "code"))
                signatures[signature] += 1
            positions.append(self.stream.tell())
            self.stream.write(evidence_json(row).encode() + b"\n")
        self.index[key] = positions
        self.kept_ids.update(ids)
        stats = {"selected": len(events)}
        if signatures:
            stats["top_windows"] = [dict(provider=p, event=e, operation=o, code=c, count=n)
                                    for (p,e,o,c),n in signatures.most_common(8)]
        if sources:
            stats["top_sources"] = [{"ip":ip, "count":n} for ip,n in sources.most_common(8)]
        return stats

    def _row(self, positions, i):
        self.stream.seek(positions[i])
        return json.loads(self.stream.readline())

    @staticmethod
    def batch_full(selected, candidate, cap):
        # Leave space for the envelope and the next group's metadata. The
        # existing policy_batch_done mechanism resumes at the same window.
        def cost(row):
            if row.get("rule_id") == "auth_correlation":
                return len(evidence_json(row)) + 50
            return 500 + len(evidence_json(row.get("sample", {})))
        return 400 + sum(map(cost, selected)) + cost(candidate) > cap

    def initial(self, context, cap, usage):
        data = self.clean(dict(context, candidates=[dict(c) for c in context["candidates"]]))
        rows = data["candidates"]
        counts = {}
        for row in rows:
            ref = row["case_ref"]
            positions = self.index.get(row.pop("key", None))
            if positions:
                self.refs[ref] = positions
                row.update(events=[], next_offset=0)
                counts[ref] = {"selected": len(positions), "initial": 0, "pages": []}
            elif row.get("rule_id") != "auth_correlation":
                row["selection"] = {"status": "incomplete"}
        usage["selected_events"] = counts
        # Reserve one complete card per group before optional metadata.
        for optional in ((), ("sample", "syslog_breakdown"), ("known_activity", "policy_event_counts")):
            for row in rows:
                if row["case_ref"] in self.refs:
                    for k in optional:
                        row.pop(k, None)
            reserve = sum(len(evidence_json(self._row(p, 0))) + 4 for p in self.refs.values())
            if len(evidence_json(data)) + reserve <= cap:
                break
        if len(evidence_json(data)) + reserve > cap:
            for row in rows:
                if row["case_ref"] in self.refs:
                    row["selection"] = {"selected": row["count"]}
        if len(evidence_json(data)) > cap:
            for row in rows:
                if row.get("rule_id") != "auth_correlation":
                    row.pop("sample", None)
        if len(evidence_json(data)) > cap:
            # No partial JSON and no silently missing groups.
            raise ValueError("Patrol candidate metadata exceeds max_initial_context_chars")
        # Give small groups a chance even when a large group came first.
        remaining = cap - len(evidence_json(data))
        pending = [row for row in rows if row["case_ref"] in self.refs]
        while pending:
            again = []
            for row in pending:
                ref = row["case_ref"]
                positions = self.refs[ref]
                i = len(row["events"])
                event = self._row(positions, i)
                nxt = i+1 if i+1 < len(positions) else None
                cost = len(evidence_json(event)) + int(i > 0) + len(evidence_json(nxt)) - len(str(i))
                if cost > remaining:
                    continue
                remaining -= cost
                row["events"].append(event)
                row["next_offset"] = nxt
                counts[ref]["initial"] += 1
                if nxt is not None:
                    again.append(row)
            pending = again
        return evidence_json(data)

    def page(self, args, cap, usage):
        ref, offset = args.get("case_ref"), args.get("offset")
        positions = self.refs.get(ref)
        if not positions or type(offset) is not int or not 0 <= offset < len(positions):
            raise ValueError("Invalid selected event reference")
        rows, end = [], offset
        remaining = cap - 120
        while end < len(positions):
            row = self._row(positions, end)
            size = len(evidence_json(row)) + 1
            if size > remaining:
                break
            rows.append(row)
            remaining -= size
            end += 1
        if not rows:
            message = '{"status":"event_exceeds_budget"}'
            return message if len(message) <= cap else ""
        usage["selected_events"][ref]["pages"].append({"offset":offset,"sent":len(rows)})
        return evidence_json({"case_ref":ref,"selected":len(positions),"events":rows,
                              "next_offset":end if end < len(positions) else None})
