#!/usr/bin/env python3
"""Install and verify the scheduled active-response component on a configured SOC host."""
import argparse
import contextlib
from datetime import datetime, timezone
import hashlib
import json
import os
from pathlib import Path
import runpy
import stat
import tempfile
import time

TREE = Path(__file__).resolve().parents[1] / "rootfs"
CONF = Path("/etc/wazuh-ai")
APP = Path("/opt/wazuh-ai")
CONFIG = CONF / "active-response.json"
PROMPTS = CONF / "prompts"
FILES = (APP / "active_response.py", APP / "fast_response.py", APP / "notification_editor.py",
         APP / "rich_reporting.py", APP / "soc.py", APP / "VERSION",
         PROMPTS / "fast-response.txt", PROMPTS / "patrol-active-response.txt",
         PROMPTS / "block-history.txt")
SETTINGS = ("source_ip_fields", "evidence_history_minutes", "evidence_max_events", "evidence_excerpt_chars")


def payload(root=Path("/"), *, editor_prompt_sha256=None):
    files = {path: (TREE.parent / "VERSION" if path.name == "VERSION" else
                    TREE / path.relative_to(root)).read_bytes() for path in FILES}
    for path, data in files.items():
        if path.suffix == ".py":
            compile(data, str(path), "exec")
        elif not data.decode("utf-8").strip():
            raise ValueError(f"Empty prompt: {path}")
    template = json.loads((TREE / CONFIG.relative_to(root)).read_bytes())
    original = CONFIG.read_bytes()
    cfg = json.loads(original)
    updated = {**{k: template[k] for k in SETTINGS}, **cfg}
    files[CONFIG] = original if updated == cfg else (json.dumps(updated, ensure_ascii=False, indent=2) + "\n").encode()
    main = CONF / "config.json"
    existing = main.read_bytes()
    settings = json.loads(existing)
    template = json.loads((TREE / main.relative_to(root)).read_bytes())
    editor = settings.get("notification_editor")
    if "notification_editor" not in settings:
        settings["notification_editor"] = template["notification_editor"]
    elif editor_prompt_sha256 and isinstance(editor, dict):
        current = editor.get("instructions", "")
        if hashlib.sha256(current.encode("utf-8")).hexdigest() == editor_prompt_sha256:
            editor["instructions"] = template["notification_editor"]["instructions"]
        elif current != template["notification_editor"]["instructions"]:
            print("Сохранена локальная инструкция редактора.")
    if settings != json.loads(existing):
        files[main] = (json.dumps(settings, ensure_ascii=False, indent=2) + "\n").encode()
    else:
        files[main] = existing
    runpy.run_path(str(TREE / APP.relative_to(root) / "notification_editor.py"))["validate"](
        settings["notification_editor"])
    return files


def verify(files):
    for path, data in files.items():
        if path.read_bytes() != data:
            raise ValueError(f"Installed file differs: {path}")
    settings = json.loads((CONF/"config.json").read_bytes())
    editor = runpy.run_path(str(APP / "notification_editor.py"))
    editor["validate"](settings["notification_editor"])
    print("Редактор уведомлений", settings["notification_editor"]["enabled"],
          "| модель", settings.get("preparation_model"))
    ar = runpy.run_path(str(APP / "active_response.py"))
    cfg, ttls, _ = ar["load_config"](CONFIG)
    for prompt in ("fast-response.txt", "patrol-active-response.txt"):
        instructions = ar["decision_prompt"](CONF, prompt)
        if "block_history" not in instructions or "timeout_reason" not in instructions:
            raise ValueError(f"Missing history instructions: {prompt}")
    rows = ar["load_state"](ar["STATE"])
    now = datetime.now(timezone.utc)
    data = ar["block_history"]({row["ip"] for row in rows}, rows, now, cfg)
    print("SOC", (APP / "VERSION").read_text().strip(), "| активная реакция включена", cfg["enabled"])
    print("Поля IP", ", ".join(cfg["source_ip_fields"]))
    print("Контекст, минут", cfg["evidence_history_minutes"], "| алертов на IP", cfg["evidence_max_events"],
          "| символов на фрагмент", cfg["evidence_excerpt_chars"])
    print("Разрешённые TTL:", ", ".join(ttls), "| дней хранения:", ar["history_retention"](cfg).days)
    print("История алертов полного патруля, ч:", ar["observation_history"](cfg).total_seconds() / 3600)
    print("Активных IP:", sum(bool(v["active_until"]) for v in data.values()),
          "| завершённых публикаций в истории:", sum(v["previous_blocks"] for v in data.values()),
          "| IP с завершёнными публикациями:", sum(v["previous_blocks"] > 0 for v in data.values()))


def replace(path, data, info):
    temp = tempfile.NamedTemporaryFile(dir=path.parent, delete=False)
    try:
        with temp as f:
            f.write(data)
            f.flush()
            os.fchown(f.fileno(), info.st_uid, info.st_gid)
            os.fchmod(f.fileno(), stat.S_IMODE(info.st_mode))
            os.fsync(f.fileno())
        os.replace(temp.name, path)
    finally:
        Path(temp.name).unlink(missing_ok=True)


def install(files):
    changes = {p: b for p, b in files.items() if not p.exists() or p.read_bytes() != b}
    if not changes:
        verify(files)
        return
    backup = Path(tempfile.mkdtemp(prefix="soc-response-backup.", dir="/root"))
    print("Резервная копия:", backup, flush=True)
    with contextlib.ExitStack() as rollback:
        for path, data in changes.items():
            if path.exists():
                old, info = path.read_bytes(), path.stat()
                (backup / path.name).write_bytes(old)
                rollback.callback(replace, path, old, info)
            else:
                info = (APP / "fast_response.py" if path.suffix == ".py" else PROMPTS / "fast-response.txt").stat()
                rollback.callback(path.unlink, missing_ok=True)
            replace(path, data, info)
        verify(files)
        rollback.pop_all()


def main():
    import fcntl

    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--check", action="store_true", help="Compare installed files and read history only")
    parser.add_argument("--editor-prompt-sha256", help="Refresh editor instructions only if the installed text matches this digest")
    args = parser.parse_args()
    os.umask(0o077)
    for path in (*FILES, CONFIG, CONF / "config.json"):
        if path.resolve() != path or (not path.is_file() and
                                     (path.exists() or path not in (PROMPTS / "block-history.txt", APP / "notification_editor.py"))):
            raise ValueError(f"Unexpected installation path: {path}")
    lock = Path(json.loads((CONF / "config.json").read_bytes())["data_directory"]) / "state/soc.lock"
    with lock.open("rb") as stream:
        print("Ожидание свободного интервала SOC, до 300 секунд", flush=True)
        deadline = time.monotonic() + 300
        while True:
            try:
                fcntl.flock(stream, fcntl.LOCK_EX | fcntl.LOCK_NB)
                break
            except BlockingIOError:
                if time.monotonic() >= deadline:
                    raise SystemExit("SOC занят. Файлы не изменены.")
                time.sleep(1)
        files = payload(editor_prompt_sha256=args.editor_prompt_sha256)
        if args.check:
            verify(files)
        else:
            install(files)


if __name__ == "__main__":
    main()
