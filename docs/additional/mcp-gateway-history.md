# Скрипт установки HTTPS-шлюза MCP

Два последовательных блока из чата «Настройка сервера Wazuh». Рабочее DNS-имя во всех примерах заменено на `wazuh.example.invalid`. Для воспроизведения подставьте имя из TLS-сертификата во все вхождения в обоих блоках. На уже работающей системе используйте проверки из [основной инструкции](mcp-installation.md).

Первый блок рассчитан на настроенный локальный MCP и сертификат Wazuh Dashboard. Шлюз слушает TCP 8443 на всех интерфейсах. В историческом развёртывании фильтрация источников была вынесена на маршрутизатор. Согласуйте доступ к порту до запуска. Секрет создаётся локально.

## Установка шлюза

```bash
(
set -euo pipefail
umask 077

BASE="/opt/wazuh-mcp"
CONF="/etc/wazuh-mcp"
PYTHON="$BASE/venv/bin/python"
DASH="/etc/wazuh-dashboard/opensearch_dashboards.yml"
HOST="wazuh.example.invalid"

echo "============================================================"
echo " WAZUH MCP HTTPS GATEWAY"
echo " Permanent Bearer Token Authentication"
echo "============================================================"

echo
echo "========== 01. PREFLIGHT =========="

test "$(id -u)" -eq 0
test -x "$PYTHON"
test -f "$CONF/analyst.json"
test -f "$DASH"

systemctl is-active --quiet wazuh-mcp

curl -fsS --max-time 10 \
    http://127.0.0.1:3000/ready >/dev/null

"$PYTHON" -c 'import httpx, uvicorn, starlette'

if ss -H -lnt 'sport = :8443' | grep -q .; then
    echo "ERROR: Port 8443 already occupied"
    exit 1
fi

if [ -e /etc/systemd/system/wazuh-mcp-gateway.service ]; then
    echo "ERROR: Gateway service already exists"
    exit 1
fi

echo "Preflight: OK"

echo
echo "========== 02. SSL CERTIFICATE =========="

CERT=$("$PYTHON" - "$DASH" <<'PY'
import re
import sys

for line in open(sys.argv[1]):
    m = re.match(
        r"^\s*server\.ssl\.certificate:\s*(.+?)\s*$",
        line
    )
    if m:
        print(m.group(1).strip().strip('"').strip("'"))
        break
PY
)

KEY=$("$PYTHON" - "$DASH" <<'PY'
import re
import sys

for line in open(sys.argv[1]):
    m = re.match(
        r"^\s*server\.ssl\.key:\s*(.+?)\s*$",
        line
    )
    if m:
        print(m.group(1).strip().strip('"').strip("'"))
        break
PY
)

test -f "$CERT"
test -f "$KEY"

echo "Certificate: $CERT"
echo "Private key: $KEY"

openssl x509 -in "$CERT" -noout \
    -subject \
    -issuer \
    -dates \
    -ext subjectAltName

openssl x509 -in "$CERT" -checkend 0 -noout

"$PYTHON" - "$CERT" "$KEY" "$HOST" <<'PY'
import ssl
import sys

cert, key, hostname = sys.argv[1:]

ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
ctx.load_cert_chain(cert, key)

info = ssl._ssl._test_decode_cert(cert)
ssl.match_hostname(info, hostname)

print("Certificate and key: OK")
print("Certificate hostname: OK")
PY

echo
echo "========== 03. GENERATE PERMANENT TOKEN =========="

"$PYTHON" - <<'PY'
import os
import json
import secrets
import hashlib

from pathlib import Path

conf = Path("/etc/wazuh-mcp")
tokenfile = conf / "external-token"
gatewayfile = conf / "gateway-credentials.json"

if gatewayfile.exists():
    raise SystemExit(
        "ERROR: Gateway credentials already exist"
    )

if tokenfile.exists():

    token = tokenfile.read_text().strip()

    if len(token) < 64:
        raise SystemExit("ERROR: Existing token too short")

    print("Existing external token preserved.")

else:

    token = "mcp_" + secrets.token_hex(32)

    fd = os.open(
        tokenfile,
        os.O_WRONLY | os.O_CREAT | os.O_EXCL,
        0o600
    )

    with os.fdopen(fd, "w") as f:
        f.write(token + "\n")
        f.flush()
        os.fsync(f.fileno())

    print("Permanent external token generated.")

os.chown(tokenfile, 0, 0)
os.chmod(tokenfile, 0o600)

analyst = json.loads(
    (conf / "analyst.json").read_text()
)

credentials = {
    "external_token_sha256": hashlib.sha256(
        token.encode()
    ).hexdigest(),
    "internal_mcp_api_key": analyst["mcp_api_key"]
}

fd = os.open(
    gatewayfile,
    os.O_WRONLY | os.O_CREAT | os.O_EXCL,
    0o600
)

with os.fdopen(fd, "w") as f:
    json.dump(credentials, f, indent=2)
    f.write("\n")

print("External token: saved")
print("Gateway credentials: saved")
print("OpenAI API key: not copied")
PY

echo
echo "========== 04. INSTALL HTTPS GATEWAY =========="

install -d -o root -g root -m 0755 \
    /opt/wazuh-mcp-gateway

cat > /opt/wazuh-mcp-gateway/gateway.py <<'PY'
import os
import json
import hmac
import time
import base64
import hashlib
import asyncio
import logging

from pathlib import Path
from contextlib import asynccontextmanager

import httpx

from starlette.applications import Starlette
from starlette.requests import Request
from starlette.responses import (
    Response,
    JSONResponse,
    StreamingResponse
)
from starlette.routing import Route
from starlette.background import BackgroundTask

VERSION = "1.0.0"

HOSTNAME = "wazuh.example.invalid"
UPSTREAM = "http://127.0.0.1:3000"

MAX_BODY = 2 * 1024 * 1024

logging.basicConfig(level=logging.INFO)

logger = logging.getLogger("mcp-gateway")

logging.getLogger("httpx").setLevel(logging.WARNING)
logging.getLogger("httpcore").setLevel(logging.WARNING)

credentials_dir = Path(
    os.environ["CREDENTIALS_DIRECTORY"]
)

credentials = json.loads(
    (credentials_dir / "gateway.json").read_text()
)

TOKEN_HASH = credentials["external_token_sha256"]
INTERNAL_KEY = credentials["internal_mcp_api_key"]

jwt_token = None
jwt_expiry = 0

jwt_lock = asyncio.Lock()

client = None

def error(status, message):

    headers = {
        "Cache-Control": "no-store"
    }

    if status == 401:
        headers["WWW-Authenticate"] = "Bearer"

    return JSONResponse(
        {"error": message},
        status_code=status,
        headers=headers
    )

def authorized(request):

    header = request.headers.get(
        "authorization", ""
    )

    scheme, separator, token = header.partition(" ")

    if not separator or scheme.lower() != "bearer":
        return False

    if not token or len(token) > 1024:
        return False

    digest = hashlib.sha256(
        token.encode()
    ).hexdigest()

    return hmac.compare_digest(
        digest,
        TOKEN_HASH
    )

def get_expiry(token):

    try:

        parts = token.split(".")

        payload = parts[1]
        payload += "=" * (-len(payload) % 4)

        data = json.loads(
            base64.urlsafe_b64decode(payload)
        )

        return int(data["exp"])

    except Exception:

        return int(time.time()) + 300

async def internal_token():

    global jwt_token, jwt_expiry

    async with jwt_lock:

        if (
            jwt_token
            and time.time() < jwt_expiry - 60
        ):
            return jwt_token

        response = await client.post(
            UPSTREAM + "/auth/token",
            json={
                "api_key": INTERNAL_KEY
            },
            timeout=20
        )

        response.raise_for_status()

        jwt_token = response.json()["access_token"]
        jwt_expiry = get_expiry(jwt_token)

        if jwt_expiry <= time.time():
            raise RuntimeError(
                "Internal token already expired"
            )

        logger.info("Internal MCP token refreshed")

        return jwt_token

async def invalidate_token(token):

    global jwt_token, jwt_expiry

    async with jwt_lock:

        if jwt_token == token:
            jwt_token = None
            jwt_expiry = 0

async def read_body(request):

    body = bytearray()

    async for chunk in request.stream():

        body.extend(chunk)

        if len(body) > MAX_BODY:
            raise ValueError("Request too large")

    return bytes(body)

def request_headers(request, token):

    headers = {}

    permitted = {
        "accept",
        "content-type",
        "last-event-id",
        "mcp-session-id",
        "mcp-protocol-version"
    }

    for name, value in request.headers.items():

        if (
            name in permitted
            or name.startswith("mcp-")
        ):
            headers[name] = value

    headers["Authorization"] = "Bearer " + token
    headers["Accept-Encoding"] = "identity"

    headers.setdefault(
        "Accept",
        "application/json, text/event-stream"
    )

    return headers

def response_headers(response):

    headers = {}

    permitted = {
        "content-type",
        "content-encoding",
        "retry-after",
        "mcp-session-id",
        "mcp-protocol-version",
        "allow"
    }

    for name, value in response.headers.items():

        if (
            name in permitted
            or name.startswith("mcp-")
        ):
            headers[name] = value

    headers["Cache-Control"] = "no-store"
    headers["X-Content-Type-Options"] = "nosniff"
    headers["X-Accel-Buffering"] = "no"

    return headers

async def forward(request, body, token):

    upstream_request = client.build_request(
        request.method,
        UPSTREAM + "/mcp",
        headers=request_headers(request, token),
        content=body
    )

    return await client.send(
        upstream_request,
        stream=True,
        follow_redirects=False
    )

async def stream_response(response):

    try:

        async for chunk in response.aiter_raw():
            yield chunk

    finally:

        await response.aclose()

async def mcp(request):

    if not authorized(request):

        return error(
            401,
            "Invalid or missing bearer token"
        )

    host = request.headers.get(
        "host", ""
    ).lower()

    if host not in {
        HOSTNAME,
        HOSTNAME + ":8443"
    }:
        return error(403, "Invalid host")

    # Native MCP clients normally do not send Origin.
    # Reject unexpected browser origins.

    origin = request.headers.get("origin")

    if origin and origin not in {
        "https://" + HOSTNAME,
        "https://" + HOSTNAME + ":8443"
    }:
        return error(403, "Invalid origin")

    if request.url.query:
        return error(400, "Query parameters not supported")

    try:

        body = await read_body(request)

    except ValueError:

        return error(413, "Request too large")

    try:

        token = await internal_token()

        response = await forward(
            request, body, token
        )

        # Renew an expired or rejected internal token.
        # Retry only when upstream rejects authorization.

        if response.status_code == 401:

            await response.aclose()
            await invalidate_token(token)

            token = await internal_token()

            response = await forward(
                request, body, token
            )

        headers = response_headers(response)

        if response.status_code in (204, 304):

            status = response.status_code

            await response.aclose()

            return Response(
                status_code=status,
                headers=headers
            )

        return StreamingResponse(
            stream_response(response),
            status_code=response.status_code,
            headers=headers,
            background=BackgroundTask(
                response.aclose
            )
        )

    except Exception as exc:

        logger.warning(
            "Upstream request failed: %s",
            type(exc).__name__
        )

        return error(
            502,
            "Internal MCP service unavailable"
        )

@asynccontextmanager
async def lifespan(app):

    global client

    client = httpx.AsyncClient(
        timeout=httpx.Timeout(
            connect=5,
            read=300,
            write=30,
            pool=10
        ),
        limits=httpx.Limits(
            max_connections=32,
            max_keepalive_connections=8
        ),
        trust_env=False
    )

    await internal_token()

    logger.info(
        "MCP HTTPS Gateway %s started",
        VERSION
    )

    try:
        yield
    finally:
        await client.aclose()

app = Starlette(
    routes=[
        Route(
            "/mcp",
            endpoint=mcp,
            methods=["POST", "GET", "DELETE"]
        )
    ],
    lifespan=lifespan
)
PY

chown root:root \
    /opt/wazuh-mcp-gateway/gateway.py

chmod 0644 \
    /opt/wazuh-mcp-gateway/gateway.py

"$PYTHON" -m py_compile \
    /opt/wazuh-mcp-gateway/gateway.py

echo "Gateway syntax: OK"

echo
echo "========== 05. CREATE SYSTEMD SERVICE =========="

cat > /etc/systemd/system/wazuh-mcp-gateway.service <<UNIT
[Unit]
Description=Wazuh MCP HTTPS Gateway
After=network-online.target wazuh-mcp.service
Wants=network-online.target
Requires=wazuh-mcp.service

[Service]
Type=simple
DynamicUser=yes

WorkingDirectory=/opt/wazuh-mcp-gateway

LoadCredential=gateway.json:/etc/wazuh-mcp/gateway-credentials.json
LoadCredential=tls.crt:$CERT
LoadCredential=tls.key:$KEY

ExecStart=$PYTHON -m uvicorn gateway:app --host 0.0.0.0 --port 8443 --ssl-certfile %d/tls.crt --ssl-keyfile %d/tls.key --no-access-log --no-proxy-headers --no-server-header --limit-concurrency 32 --timeout-keep-alive 10

Environment=PYTHONUNBUFFERED=1
Environment=PYTHONDONTWRITEBYTECODE=1

Restart=on-failure
RestartSec=5
TimeoutStopSec=15

MemoryMax=512M
CPUQuota=100%
TasksMax=64
LimitNOFILE=4096

UMask=0077
NoNewPrivileges=true
PrivateTmp=true
PrivateDevices=true

ProtectSystem=strict
ProtectHome=true
ProtectKernelTunables=true
ProtectKernelModules=true
ProtectControlGroups=true

RestrictSUIDSGID=true
RestrictRealtime=true

CapabilityBoundingSet=
AmbientCapabilities=

StandardOutput=journal
StandardError=journal

[Install]
WantedBy=multi-user.target
UNIT

chmod 0644 \
    /etc/systemd/system/wazuh-mcp-gateway.service

systemd-analyze verify \
    /etc/systemd/system/wazuh-mcp-gateway.service

echo
echo "========== 06. START GATEWAY =========="

systemctl daemon-reload
systemctl enable --now wazuh-mcp-gateway

READY=0

for ATTEMPT in $(seq 1 20); do

    CODE=$(curl \
        --noproxy '*' \
        --resolve "$HOST:8443:127.0.0.1" \
        --max-time 5 \
        -s -o /dev/null \
        -w '%{http_code}' \
        "https://$HOST:8443/mcp" || true)

    if [ "$CODE" = "401" ]; then
        READY=1
        break
    fi

    sleep 2

done

if [ "$READY" -ne 1 ]; then

    echo "ERROR: Gateway readiness check failed"

    journalctl \
        -u wazuh-mcp-gateway \
        -n 40 --no-pager

    systemctl disable --now \
        wazuh-mcp-gateway

    echo "Check TLS trust and service permissions."
    echo "Generated token preserved."
    exit 1
fi

echo "HTTPS gateway: OK"

echo
echo "========== 07. AUTHENTICATION TEST =========="

if ! "$PYTHON" - <<'PY'
import ssl
import json
import socket
import asyncio

from pathlib import Path

import httpx

from mcp import ClientSession
from mcp.client.streamable_http import (
    streamablehttp_client
)

HOST = "wazuh.example.invalid"
URL = "https://" + HOST + ":8443/mcp"

# Resolve the service locally for installation testing.
# TLS hostname and CA verification remain enabled.

original_getaddrinfo = socket.getaddrinfo

def local_getaddrinfo(host, *args, **kwargs):

    if host in (HOST, HOST.encode()):
        host = "127.0.0.1"

    return original_getaddrinfo(
        host, *args, **kwargs
    )

socket.getaddrinfo = local_getaddrinfo

token = Path(
    "/etc/wazuh-mcp/external-token"
).read_text().strip()

async def main():

    async with httpx.AsyncClient(
        timeout=20,
        trust_env=False
    ) as client:

        response = await client.get(URL)

        print(
            "Missing token:",
            response.status_code
        )

        assert response.status_code == 401

        response = await client.get(
            URL,
            headers={
                "Authorization": "Bearer invalid-token"
            }
        )

        print(
            "Invalid token:",
            response.status_code
        )

        assert response.status_code == 401

        response = await client.post(
            URL.replace("/mcp", "/auth/token")
        )

        print(
            "External token endpoint:",
            response.status_code
        )

        assert response.status_code == 404

    headers = {
        "Authorization": "Bearer " + token
    }

    async with streamablehttp_client(
        URL,
        headers=headers,
        timeout=60
    ) as streams:

        read_stream, write_stream, _ = streams

        async with ClientSession(
            read_stream,
            write_stream
        ) as session:

            await session.initialize()

            print("External MCP handshake: OK")

            result = await session.list_tools()

            print("Available tools:", len(result.tools))

            if not result.tools:
                raise RuntimeError("No tools available")

            for tool in result.tools:
                print(" -", tool.name)

    print("Permanent token authentication: OK")

asyncio.run(main())
PY
then

    echo "ERROR: External MCP authentication test failed"

    systemctl disable --now wazuh-mcp-gateway

    journalctl \
        -u wazuh-mcp-gateway \
        -n 40 --no-pager

    exit 1
fi

echo
echo "========== 08. NETWORK LISTENERS =========="

ss -lntp 'sport = :3000 or sport = :8443'

echo
echo "========== 09. SERVICE STATUS =========="

for SVC in \
    wazuh-manager \
    wazuh-indexer \
    wazuh-dashboard \
    filebeat \
    wazuh-mcp \
    wazuh-mcp-gateway
do
    printf '%-25s %s\n' \
        "$SVC" "$(systemctl is-active "$SVC" || true)"
done

echo
echo "========== 10. CREDENTIAL PERMISSIONS =========="

stat -c '%A %U:%G %n' \
    "$CONF/external-token" \
    "$CONF/gateway-credentials.json"

echo
echo "============================================================"
echo " INSTALLATION COMPLETE"
echo "============================================================"

echo
echo "MCP URL: https://$HOST:8443/mcp"
echo "Transport: Streamable HTTP"
echo "Authentication: Permanent Bearer Token"
echo "Token expiration: None"
echo "Allowed IPv4 addresses: ALL"

echo
echo "Read permanent token:"
echo "cat $CONF/external-token"

echo
echo "Gateway logs:"
echo "journalctl -u wazuh-mcp-gateway -f"

echo
echo "Existing Wazuh configuration unchanged."
echo "Configure source IP restrictions on MikroTik."

)
```

## Исправление доступа службы к venv

После первого запуска служебному пользователю потребовался доступ к существующему окружению Python. Ниже приведён последующий блок. После его применения сервер подтвердил успешную авторизацию и перечисление 35 инструментов.

```bash
(
set -euo pipefail

BASE="/opt/wazuh-mcp"
CONF="/etc/wazuh-mcp"
PYTHON="$BASE/venv/bin/python"
SERVICE="wazuh-mcp-gateway"
GROUP="wazuh-mcp-runtime"
HOST="wazuh.example.invalid"

echo "============================================================"
echo " WAZUH MCP GATEWAY - PERMISSION FIX"
echo "============================================================"

echo
echo "========== 01. PREFLIGHT =========="

test "$(id -u)" -eq 0
test -x "$PYTHON"
test -f "$CONF/external-token"
test -f "$CONF/gateway-credentials.json"
test -f "/etc/systemd/system/$SERVICE.service"

systemctl stop "$SERVICE" || true

echo
echo "========== 02. CURRENT PERMISSIONS =========="

namei -l "$PYTHON"

echo
echo "========== 03. INSTALL ACL SUPPORT =========="

if ! command -v setfacl >/dev/null 2>&1; then
    apt-get update
    apt-get install -y --no-install-recommends acl
else
    echo "ACL already installed."
fi

echo
echo "========== 04. CREATE RUNTIME GROUP =========="

if ! getent group "$GROUP" >/dev/null; then
    groupadd --system "$GROUP"
fi

getent group "$GROUP"

echo
echo "========== 05. GRANT RESTRICTED ACCESS =========="

setfacl -m "g:$GROUP:--x" "$BASE"

find "$BASE/venv" -type d \
    -exec setfacl -m "g:$GROUP:r-x" {} +

find "$BASE/venv" -type f \
    -exec setfacl -m "g:$GROUP:r-X" {} +

echo "Python runtime access granted."
echo "Configuration permissions unchanged."

echo
echo "========== 06. SYSTEMD OVERRIDE =========="

install -d -m 0755 \
    "/etc/systemd/system/$SERVICE.service.d"

cat > "/etc/systemd/system/$SERVICE.service.d/runtime.conf" <<EOF
[Service]
SupplementaryGroups=$GROUP
EOF

chmod 0644 \
    "/etc/systemd/system/$SERVICE.service.d/runtime.conf"

systemctl daemon-reload

systemd-analyze verify "$SERVICE.service"

echo
echo "========== 07. START GATEWAY =========="

systemctl reset-failed "$SERVICE" || true
systemctl start "$SERVICE"

READY=0

for ATTEMPT in $(seq 1 15); do

    CODE=$(curl \
        --noproxy '*' \
        --resolve "$HOST:8443:127.0.0.1" \
        --max-time 5 \
        -s -o /dev/null \
        -w '%{http_code}' \
        "https://$HOST:8443/mcp" || true)

    echo "Attempt $ATTEMPT: HTTP $CODE"

    if [ "$CODE" = "401" ]; then
        READY=1
        break
    fi

    sleep 2

done

if [ "$READY" -ne 1 ]; then

    echo "ERROR: Gateway startup or HTTPS check failed."

    journalctl -u "$SERVICE" -n 40 --no-pager

    systemctl disable --now "$SERVICE" || true

    exit 1
fi

echo "Gateway HTTPS: OK"
echo "Missing token rejected: OK"

echo
echo "========== 08. AUTHENTICATED MCP TEST =========="

if ! "$PYTHON" - <<'PY'
import socket
import asyncio
import httpx

from pathlib import Path
from mcp import ClientSession
from mcp.client.streamable_http import streamablehttp_client

HOST = "wazuh.example.invalid"
URL = f"https://{HOST}:8443/mcp"

original = socket.getaddrinfo

def resolve(host, *args, **kwargs):

    if host in (HOST, HOST.encode()):
        host = "127.0.0.1"

    return original(host, *args, **kwargs)

socket.getaddrinfo = resolve

token = Path(
    "/etc/wazuh-mcp/external-token"
).read_text().strip()

async def main():

    async with httpx.AsyncClient(
        timeout=20,
        trust_env=False
    ) as client:

        response = await client.get(
            URL,
            headers={
                "Authorization": "Bearer invalid-token"
            }
        )

        print("Invalid token:", response.status_code)

        assert response.status_code == 401

        response = await client.post(
            URL.replace("/mcp", "/auth/token")
        )

        print("External token endpoint:", response.status_code)

        assert response.status_code == 404

    async with streamablehttp_client(
        URL,
        headers={
            "Authorization": "Bearer " + token
        },
        timeout=60
    ) as streams:

        read_stream, write_stream, _ = streams

        async with ClientSession(
            read_stream,
            write_stream
        ) as session:

            await session.initialize()

            print("External MCP handshake: OK")

            result = await session.list_tools()

            print("Available tools:", len(result.tools))

            if not result.tools:
                raise RuntimeError("No tools available")

            for tool in result.tools:
                print(" -", tool.name)

    print("TLS certificate verification: OK")
    print("Permanent token authentication: OK")

asyncio.run(main())
PY
then
    echo "ERROR: Authentication test failed."
    systemctl disable --now "$SERVICE" || true
    journalctl -u "$SERVICE" -n 40 --no-pager
    exit 1
fi

echo
echo "========== 09. ENABLE AUTOSTART =========="

systemctl enable "$SERVICE"

echo
echo "========== 10. SERVICE STATUS =========="

systemctl show "$SERVICE" \
    -p ActiveState \
    -p SubState \
    -p DynamicUser \
    -p SupplementaryGroups \
    -p MemoryCurrent \
    -p NRestarts

echo
echo "========== 11. NETWORK LISTENERS =========="

ss -lntp 'sport = :3000 or sport = :8443'

echo
echo "========== 12. INTERNAL MCP READINESS =========="

curl -fsS --max-time 10 \
    http://127.0.0.1:3000/ready \
    | python3 -m json.tool

echo
echo "========== 13. CREDENTIAL PERMISSIONS =========="

stat -c '%A %U:%G %n' \
    "$CONF/external-token" \
    "$CONF/gateway-credentials.json" \
    "$CONF/server.env" \
    "$CONF/analyst.json"

echo
echo "============================================================"
echo " GATEWAY INSTALLATION COMPLETE"
echo "============================================================"

echo "URL: https://$HOST:8443/mcp"
echo "Transport: Streamable HTTP"
echo "Authentication: Permanent Bearer Token"
echo "Token expiration: None"
echo "Allowed IPv4 addresses: ALL"
echo
echo "Existing token preserved."
echo "Read token: cat $CONF/external-token"
echo
echo "Existing Wazuh services unchanged."

)
```
