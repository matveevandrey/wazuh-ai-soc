#!/usr/bin/env python3
"""Export Wazuh Manager rule definitions, groups, exclusions and alert thresholds."""
import argparse
import base64
from collections import Counter, defaultdict
import csv
from datetime import datetime, timezone
import getpass
import http.client
import json
import os
from pathlib import Path
import re
import shutil
import ssl
import sys
import tarfile
import tempfile
from urllib.parse import urlencode


def api_reader(cert, port):
    match = re.search(r"-----BEGIN CERTIFICATE-----.*?-----END CERTIFICATE-----",
                      cert.read_text(), re.S)
    if not match:
        raise ValueError(f"No PEM certificate in {cert}")
    expected = ssl.PEM_cert_to_DER_cert(match.group())
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    context.check_hostname = False
    context.verify_mode = ssl.CERT_NONE  # Pin the local leaf before sending any credentials.

    def request(method, path, auth):
        conn = http.client.HTTPSConnection("127.0.0.1", port, context=context, timeout=120)
        try:
            conn.connect()
            if conn.sock.getpeercert(binary_form=True) != expected:
                raise ValueError("TLS certificate mismatch. Check WAZUH_API_CERT")
            conn.request(method, path, headers={"Authorization": auth, "Accept": "application/json"})
            response = conn.getresponse()
            if response.status != 200:
                raise ValueError(f"{method} {path}: HTTP {response.status} {response.reason}")
            return response.read()
        finally:
            conn.close()

    if not sys.stdin.isatty():
        raise ValueError("Run the downloaded script in an interactive terminal")
    user = input("Wazuh Server API username [wazuh]: ").strip() or "wazuh"
    password = getpass.getpass("Wazuh Server API password: ")
    basic = base64.b64encode(f"{user}:{password}".encode()).decode()
    token = request("POST", "/security/user/authenticate?raw=true", "Basic " + basic).decode().strip()
    if not token:
        raise ValueError("Empty API token")

    def get(path, **params):
        reply = json.loads(request("GET", path + "?" + urlencode(params), "Bearer " + token))
        data = reply.get("data", {})
        if reply.get("error") != 0 or data.get("total_failed_items", 0):
            raise ValueError(f"Incomplete API result: {path}")
        return data
    return get


def filename(row):
    return row.get("filename") or row["file"]


def pages(get, path, **params):
    result, seen, total = [], set(), None
    while True:
        data = get(path, offset=len(result), limit=500, status="all", **params)
        if total is None:
            total = int(data["total_affected_items"])
        if total != int(data["total_affected_items"]):
            raise ValueError(f"Inventory changed during pagination: {path}")
        batch = data["affected_items"]
        for row in batch:
            key = (row.get("id"), row["relative_dirname"], filename(row), row["status"])
            if key in seen or row["status"] not in ("enabled", "disabled"):
                raise ValueError(f"Duplicate or unexpected status: {key}")
            seen.add(key)
            result.append(row)
        if len(result) == total:
            return result
        if not batch or len(result) > total:
            raise ValueError(f"Incomplete inventory: {path}")


def write_tsv(path, columns, rows):
    with path.open("w", encoding="utf-8", newline="") as stream:
        writer = csv.writer(stream, delimiter="\t")
        writer.writerow(columns)
        writer.writerows(rows)


def collect(get, out):
    rules = pages(get, "/rules", sort="id")
    files = pages(get, "/rules/files")
    groups = defaultdict(Counter)
    counts = Counter()
    rows = []
    for r in rules:
        status = r["status"]
        counts[status] += 1
        tags = sorted(set(r.get("groups") or []))
        for tag in tags or ["(без группы)"]:
            groups[tag][status] += 1
        rows.append((status, r["id"], r["level"], ", ".join(tags), r["relative_dirname"],
                     filename(r), r.get("description", "")))
    write_tsv(out / "rules.tsv", ["status","rule_id","level","groups","directory","file","description"],
              sorted(rows, key=lambda x: (x[0], int(x[1]), x[4], x[5])))
    write_tsv(out / "groups.tsv", ["group","enabled","disabled"],
              ((k, groups[k]["enabled"], groups[k]["disabled"]) for k in sorted(groups)))
    write_tsv(out / "rule-files.tsv", ["status","directory","file"],
              sorted((r["status"], r["relative_dirname"], filename(r)) for r in files))
    for section in ("ruleset", "alerts"):
        config = get("/manager/configuration", section=section)["affected_items"]
        (out / f"manager-{section}.json").write_text(json.dumps(config, ensure_ascii=False, indent=2)+"\n")
    summary = dict(collected_utc=datetime.now(timezone.utc).isoformat(),
                   rule_definitions=dict(counts), distinct_rule_ids=len({r["id"] for r in rules}),
                   rule_files=dict(Counter(r["status"] for r in files)), groups=len(groups))
    (out / "summary.json").write_text(json.dumps(summary, indent=2)+"\n")
    return counts


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--observed", type=Path, help="Previously exported rules-30d.tsv")
    args = parser.parse_args()
    os.umask(0o077)
    cert = Path(os.environ.get("WAZUH_API_CERT", "/var/ossec/api/configuration/ssl/server.crt"))
    get = api_reader(cert, int(os.environ.get("WAZUH_API_PORT", "55000")))
    out = Path(tempfile.mkdtemp(prefix="wazuh-rules-inventory.", dir="/root"))
    print("Каталог выгрузки:", out, flush=True)
    counts = collect(get, out)
    if args.observed:
        shutil.copyfile(args.observed, out / "rules-30d.tsv")
    archive = Path(str(out) + ".tar.gz")
    with tarfile.open(archive, "x:gz") as tar:
        for path in sorted(out.iterdir()):
            tar.add(path, arcname=path.name)
    print(f"Определений правил: enabled={counts['enabled']}, disabled={counts['disabled']}")
    print("Пришлите архив:", archive)


if __name__ == "__main__":
    try:
        main()
    except (OSError, ValueError, KeyError, EOFError, http.client.HTTPException) as exc:
        sys.exit(f"ERROR: {exc}")
