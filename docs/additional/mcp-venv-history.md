# Установка пакета GenSecAI 5.1.1

Фрагмент этапа 03 установщика из чата «Настройка сервера Wazuh». На Debian 12 использовались Python 3.11, каталог исходников `/opt/wazuh-mcp/src` и среда `/opt/wazuh-mcp/venv`. Команды ниже устанавливают пакет. Настройка учётных записей Manager/Indexer и запуск службы выполнялись отдельными этапами.

```bash
(
set -euo pipefail
VERSION=5.1.1
BASE=/opt/wazuh-mcp
PYTHON="$BASE/venv/bin/python"
if [ -x "$PYTHON" ] && "$PYTHON" -c \
    'import importlib.metadata; assert importlib.metadata.version("wazuh-mcp-server") == "5.1.1"' \
    2>/dev/null
then

    echo "GenSecAI $VERSION already installed."

else

    echo "MCP package missing or incomplete."

    if ! dpkg-query -W -f='${Status}' python3.11-venv \
        2>/dev/null | grep -q '^install ok installed$'
    then
        apt-get update
        apt-get install -y python3-venv python3.11-venv
    fi

    if [ -e "$BASE/venv" ]; then
        mv "$BASE/venv" \
           "$BASE/venv.incomplete-$(date +%Y%m%d-%H%M%S)"
    fi

    if [ ! -f "$BASE/src/pyproject.toml" ]; then

        TMP=$(mktemp -d)
        trap 'rm -rf "$TMP"' EXIT

        install -d -m 0750 "$BASE/src"

        curl -fSL \
            --retry 2 \
            --connect-timeout 15 \
            --max-time 180 \
            "https://github.com/gensecaihq/Wazuh-MCP-Server/archive/refs/tags/v${VERSION}.tar.gz" \
            -o "$TMP/mcp.tar.gz"

        sha256sum "$TMP/mcp.tar.gz"

        tar -xzf "$TMP/mcp.tar.gz" \
            --strip-components=1 \
            --no-same-owner \
            --no-same-permissions \
            -C "$BASE/src"
    fi

    python3 - "$BASE/src/pyproject.toml" "$VERSION" <<'PY'
import sys
import tomllib

with open(sys.argv[1], "rb") as f:
    project = tomllib.load(f)["project"]

if project["version"] != sys.argv[2]:
    raise SystemExit("ERROR: Unexpected MCP source version")

print("Source version:", project["version"])
PY

    python3 -m venv "$BASE/venv"

    "$PYTHON" -m pip install \
        --disable-pip-version-check \
        --upgrade pip setuptools wheel

    "$PYTHON" -m pip install \
        --disable-pip-version-check \
        --no-cache-dir \
        "$BASE/src"

fi

)
```
