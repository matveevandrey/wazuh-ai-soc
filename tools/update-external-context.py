#!/usr/bin/env python3
"""Apply External Context to an existing SOC + Telegram gateway. No new units."""
import argparse
import asyncio
from contextlib import ExitStack
import json
import os
from pathlib import Path
import runpy
import subprocess
import sys

TOOLS = Path(__file__).resolve().parent
ROOT = TOOLS.parent
APP = Path("/opt/wazuh-ai")
CONF = Path("/etc/wazuh-ai")
SRC = ROOT/"rootfs/opt/wazuh-ai"
TEMPLATES = ROOT/"rootfs/etc/wazuh-ai"
sys.path.insert(0,str(SRC))
import external_context as ext

gateway = runpy.run_path(str(TOOLS/"update-telegram-mcp.py"))
soc = runpy.run_path(str(TOOLS/"install-patrol-daily.py"))


def check(value, message):
    if not value:
        raise RuntimeError(message)


async def probe(snapshot, host, ip, negative_client=None, unassigned_host=None):
    """Test all five methods with the actual client ID from the device, never dump records."""
    context = ext.Context("patrol", **snapshot)
    dialog = ext.Context("telegram", **snapshot)
    async def get(client, tool, **args):
        data = await client.fetch(tool,args)
        print(tool, data["status"], "строк", data.get("total",0), flush=True)
        check(data["status"] == "ok", "External Context check failed: " + tool)
        return data["items"]
    device, = await get(context,"get_device_by_hostname",hostname=host)
    client = device["client_id"]
    other, = await get(dialog,"get_device_by_ip",ip=ip,client_id=client)
    check(device["uuid"] == other["uuid"], "Hostname and IP refer to different devices")
    await get(context,"get_client_info",client_id=client)
    devices = await get(context,"get_client_devices",client_id=client)
    check(any(row["uuid"] == device["uuid"] for row in devices), "Device missing from client list")
    await get(dialog,"get_client_networks",client_id=client)
    print("OK. UUID совпадает, ID клиента получен из карточки. Проверены все пять функций.")
    if negative_client is not None:
        check(context.identity(context.client(negative_client)) != context.identity(client),
              "Negative control must use a different client")
        for tool, params in (("get_device_by_hostname", {"hostname":host}), ("get_device_by_ip", {"ip":ip})):
            check(tool in context.parameters, "Server-side client parameter missing for " + tool)
            scope = {"same_client":True} if context.reuse else {"client_id":client}
            row, = await get(context, tool, **params, **scope)
            check(row["uuid"] == device["uuid"], "Client filter returned a different device")
            empty = await dialog.fetch(tool, dict(params, client_id=negative_client))
            check(empty["status"] == "not_found",
                  f"Expected an empty result for negative control {tool}, got {empty['status']}")
            print(tool, "OK: фильтр клиента и пустой ответ проверены")
    if unassigned_host:
        isolated = ext.Context("telegram", **snapshot)
        result = await isolated.fetch("get_device_by_hostname", {"hostname":unassigned_host})
        check(result["status"] == "unassigned_client" and len(result.get("items", [])) == 1
              and not isolated.clients and "client_id" not in result["items"][0],
              "Unassigned device check failed: " + result["status"])
        print("OK: ID клиента не задан. Карточка доступна, привязка не создана.")


def regular(path, private=False):
    check(path.resolve() == path and path.is_file(), "Unexpected file: " + str(path))
    info = path.stat()
    check(info.st_uid == 0 and not info.st_mode & (0o077 if private else 0o022),
          "Unsafe permissions: " + str(path))
    return info


def build(args):
    config_path = CONF/"config.json"
    regular(config_path)
    cfg = json.loads(config_path.read_bytes())
    version = APP/"VERSION"
    regular(version)
    check(version.read_text().strip() in {"1.30.0-dev",(ROOT/"VERSION").read_text().strip()},
          "Expected SOC 1.30.0-dev or this release")
    credfile = CONF/cfg["credentials_file"]
    check(credfile == CONF/"credentials.json", "Expected standard SOC credential path")
    regular(credfile,True)
    creds = json.loads(credfile.read_bytes())
    if args.token_file:
        path = args.token_file
        check(path.is_file() and not path.is_symlink() and path.stat().st_size <= 16384,
              "Invalid token file")
        creds[ext.TOKEN] = path.read_text(encoding="utf-8-sig").strip()
    changes = {version:(ROOT/"VERSION").read_bytes(), credfile:credfile.read_bytes()}
    if args.token_file:
        changes[credfile] = (json.dumps(creds,ensure_ascii=False,indent=2)+"\n").encode()
    metadata = {}
    target = APP/"external_context.py"
    if target.exists() or target.is_symlink():
        regular(target)
    data = (SRC/target.name).read_bytes()
    compile(data,filename=str(target),mode="exec")
    changes[target] = data
    for filename in (ext.CONFIG,ext.MAPPING):
        target = CONF/filename
        if target.exists() or target.is_symlink():
            regular(target)
            original = target.read_bytes()
        else:
            original = (TEMPLATES/filename).read_bytes()
            metadata[target] = regular(CONF/"config.json")
        changes[target] = original
    settings = json.loads(changes[CONF/ext.CONFIG])
    if getattr(args, "init_client_scope", False) and "client_scope" not in settings:
        template = json.loads((TEMPLATES/ext.CONFIG).read_bytes())
        settings["client_scope"] = template["client_scope"]
        # Extend only the exact stock mapping. Operator-approved field lists take precedence.
        standard = json.loads((TEMPLATES/ext.MAPPING).read_bytes())
        existing = json.loads(changes[CONF/ext.MAPPING])
        if "network" in existing and "client_id" not in existing["network"]:
            existing["network"]["client_id"] = standard["network"]["client_id"]
            if existing == standard:
                changes[CONF/ext.MAPPING] = (TEMPLATES/ext.MAPPING).read_bytes()
        changes[CONF/ext.CONFIG] = (json.dumps(settings,ensure_ascii=False,indent=2)+"\n").encode()
    if args.base_url:
        check(args.token_file or settings.get("base_url") == args.base_url,
              "Supply a token file when configuring a new service URL")
        check(not settings.get("enabled") or settings["base_url"] == args.base_url,
              "Refusing to overwrite an active external service URL")
        settings.update(enabled=True,base_url=args.base_url)
        changes[CONF/ext.CONFIG] = (json.dumps(settings,ensure_ascii=False,indent=2)+"\n").encode()
    snapshot = dict(config=settings,mapping=json.loads(changes[CONF/ext.MAPPING]),token=creds.get(ext.TOKEN))
    if settings.get("enabled") is not False:
        check(settings.get("modes"), "No external context modes")
        for mode in settings["modes"]:
            ext.Context(mode, **snapshot)
    if args.hostname:
        check(settings["enabled"],"External Context disabled")
    return changes, metadata, snapshot, cfg


def verify_deployed(snapshot, original, files):
    check(all(path.read_bytes()==body for path,body in files.items()), "SOC file verification failed")
    check(json.loads((CONF/"config.json").read_bytes()) == original, "SOC settings changed")
    module = runpy.run_path(str(APP/"external_context.py"))
    installed = module["bundle"](json.loads((CONF/"credentials.json").read_bytes()),CONF)
    check(installed == (snapshot if snapshot["config"]["enabled"] else None), "SOC external settings differ")
    gw = gateway["gw"]
    check((gw["GATEWAY"].parent/"external_context.py").read_bytes() == (APP/"external_context.py").read_bytes(),
          "Gateway adapter mismatch")
    dialog = json.loads(gw["SECRET"].read_bytes())["dialog"]
    expected = installed if installed and "telegram" in installed["config"]["modes"] else None
    check(dialog.get("external_context")==expected,"Gateway settings mismatch")
    if expected:
        invocation = gw["run"]("systemctl","show",gw["UNIT"],"-p","InvocationID","--value").strip()
        logs = gw["run"]("journalctl","--no-pager","-o","cat","_SYSTEMD_INVOCATION_ID="+invocation)
        check("External context ready tools="+str(len(expected["config"]["endpoints"])) in logs,
              "External Context unavailable in the running Telegram gateway")
    subprocess.run([gateway["PY"],"-B","-c","import analyst, external_context, soc; print('SOC',soc.VERSION)"],
                   cwd=APP, check=True,timeout=45)
    print("OK. Модули SOC и шлюза, настройки и версия проверены.")


def update_gateway(snapshot, verify):
    """Update just the shared adapter and its credential snapshot, then check the live receiver."""
    gw = gateway["gw"]
    adapter = gw["GATEWAY"].parent / "external_context.py"
    secret = gw["SECRET"]
    regular(adapter)
    regular(secret, True)
    runtime = json.loads(secret.read_bytes())
    enabled = snapshot["config"]["enabled"] and "telegram" in snapshot["config"]["modes"]
    if enabled:
        runtime["dialog"]["external_context"] = snapshot
    else:
        runtime["dialog"].pop("external_context", None)
    changes = {adapter:(SRC/adapter.name).read_bytes(), secret:(json.dumps(runtime)+"\n").encode()}
    restarted = False

    def restart():
        gateway["run"]("systemctl", "restart", gw["UNIT"])
        gateway["check_services"]()

    def check_runtime(files):
        nonlocal restarted
        restarted = True
        restart()
        check(all(p.read_bytes() == b for p,b in files.items()), "Gateway file verification failed")
        verify()

    try:
        # Separate rollback scopes because both modules have the same basename.
        soc["apply"](changes, check_runtime)
    except BaseException:
        if restarted:
            print("Возврат предыдущих файлов шлюза и повторный запуск", flush=True)
            restart()
        raise


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--base-url")
    parser.add_argument("--token-file",type=Path)
    parser.add_argument("--hostname")
    parser.add_argument("--ip")
    parser.add_argument("--init-client-scope", action="store_true",
                        help="Add the template client_scope only when not configured")
    parser.add_argument("--negative-client-id", help="Known unrelated client with no matching name or IP")
    parser.add_argument("--unassigned-hostname", help="Known device without a client binding")
    args = parser.parse_args()
    check(bool(args.hostname)==bool(args.ip),"Supply both --hostname and --ip")
    check(args.hostname or not (args.negative_client_id or args.unassigned_hostname),
          "Supply --hostname and --ip for the additional checks")
    check(os.geteuid()==0,"Use the existing administrator shell")
    os.umask(0o077)
    import fcntl
    with ExitStack() as stack:
        for path in ("/run/wazuh-mcp-upgrade.lock","/run/wazuh-ai-blocklist-install.lock"):
            handle = stack.enter_context(open(path,"a"))
            fcntl.flock(handle,fcntl.LOCK_EX|fcntl.LOCK_NB)
        gateway["ready"]()
        for service in (gateway["SERVER"], gateway["UNIT"]):
            gateway["run"]("systemctl","is-active","--quiet",service)
        files, meta, snapshot, config = build(args)
        if args.hostname:
            asyncio.run(probe(snapshot,args.hostname,args.ip,args.negative_client_id,args.unassigned_hostname))
        print("Ожидание свободного интервала SOC, до 300 секунд",flush=True)
        lock = Path(config["data_directory"])/"state/soc.lock"
        fd = stack.enter_context(lock.open("rb")).fileno()
        subprocess.run(["flock","-x","-w","300",str(fd)],pass_fds=(fd,),check=True)
        refreshed, current_meta, current_snapshot, current_config = build(args)
        check((refreshed,current_meta.keys(),current_snapshot,current_config) ==
              (files,meta.keys(),snapshot,config),"Configuration changed during preflight")
        def verify(paths):
            update_gateway(snapshot, lambda:verify_deployed(snapshot,config,paths))
        soc["apply"](files,verify,new_metadata=current_meta)
        print("Готово. Режимы External Context:",
              snapshot["config"]["modes"] if snapshot["config"]["enabled"] else "отключён")


if __name__ == "__main__":
    main()
