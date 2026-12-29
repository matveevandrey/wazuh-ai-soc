"""Read-only inventory enrichment. Never forward a model-supplied URL or raw HTTP body."""
import asyncio
import http.client
import ipaddress
import json
import logging
from pathlib import Path
import re
import ssl
from urllib.parse import quote, urlencode, urlsplit

CONF = Path("/etc/wazuh-ai")
CONFIG = "external-context.json"
MAPPING = "external-context-mapping.json"
TOKEN = "external_context_token"
LOG = logging.getLogger("external-context")
TOOLS = {
    "get_device_by_hostname": ("hostname", "device", "Устройство по точному сетевому имени."),
    "get_device_by_ip": ("ip", "device", "Устройство по точному IP интерфейса. Адрес может повторяться."),
    "get_client_info": ("client_id", "client", "Карточка клиента по client_id."),
    "get_client_devices": ("client_id", "device", "Устройства клиента по client_id."),
    "get_client_networks": ("client_id", "network", "Сети клиента по client_id."),
}
MODES = {"patrol", "daily", "weekly", "vulnerability", "telegram"}
SECRET = re.compile(r"password|secret|token|authorization|credential|cookie|api.?key|пароль|токен|строкаподключения", re.I)


def dumps(data):
    return json.dumps(data, ensure_ascii=False, separators=(",", ":"), allow_nan=False)


def bundle(creds, directory=CONF):
    path = directory / CONFIG
    if not path.exists():
        return None
    cfg = json.loads(path.read_bytes())
    if cfg["enabled"] is False:
        return None
    return {"config": cfg, "mapping": json.loads((directory / MAPPING).read_bytes()),
            "token": creds.get(TOKEN)}


def require(test):
    if not test:
        raise ValueError("Invalid external context settings or data")


def validate_fields(mapping, nested=False):
    require(isinstance(mapping, dict) and mapping)
    for name, path in mapping.items():
        require(re.fullmatch(r"[a-z][a-z0-9_]*", name) and not SECRET.search(name))
        if isinstance(path, dict):
            require(not nested and set(path) == {"path", "fields"})
            validate_fields(path["fields"], True)
            path = path["path"]
        require(isinstance(path, str) and path and not SECRET.search(path))


def field(obj, path):
    for key in path.split("."):
        if not isinstance(obj, dict):
            return None
        obj = obj.get(key)
    return obj


def address(value):
    require(isinstance(value, str) and "%" not in value)
    return str(ipaddress.ip_address(value))


def hostname(value):
    require(isinstance(value, str))
    name = value.rstrip(".").encode("idna").decode("ascii").lower()
    require(len(name) <= 253 and all(re.fullmatch(r"[a-z0-9_][a-z0-9_-]{0,62}", label)
                                     for label in name.split(".")))
    return name


def definition(name, reuse=False):
    key, _, meaning = TOOLS[name]
    props = {key: {"type":"string"}, "offset":{"type":"integer","minimum":0},
             "limit":{"type":"integer","minimum":1}}
    if key != "client_id":
        props["client_id"] = {"type":"string","description":"Известный ID для уточнения совпадения"}
        if reuse:
            props["same_client"] = {"type":"boolean","description":
                "Только для связанного устройства единственного подтверждённого клиента. Не совмещай с client_id."}
    return {"type":"function", "name":name, "description":meaning +
            " Внешний справочник, только чтение. Для продолжения используй next_offset.",
            "strict":False, "parameters":{"type":"object", "properties":props,
                                         "additionalProperties":False, "required":[key]}}


def optional(mode, settings):
    if not settings:
        return None
    try:
        if mode not in settings["config"]["modes"]:
            return None
        return Context(mode, **settings)
    except (ValueError, KeyError, TypeError, AttributeError):
        LOG.warning("External context disabled mode=%s reason=configuration", mode)
        return None


def for_soc(mode, creds):
    try:
        return optional(mode, bundle(creds))
    except (OSError, ValueError, TypeError, KeyError):
        LOG.warning("External context unavailable mode=%s reason=configuration", mode)
        return None


class Context:
    """One per question or analysis. Only projected records enter the model or local tables."""
    def __init__(self, mode, config, mapping, token):
        require(isinstance(config,dict) and isinstance(mapping,dict))
        self.mode, self.cfg, self.mapping = mode, config, mapping
        cfg = config
        require(cfg["enabled"] is True and isinstance(cfg["modes"], list)
                and mode in cfg["modes"] and set(cfg["modes"]) <= MODES)
        for key, maximum in (("timeout_seconds",60), ("page_size",1000), ("preview_rows",100),
                             ("max_requests",100), ("max_field_chars",4096)):
            require(type(cfg[key]) is int and 1 <= cfg[key] <= maximum)
        require(type(cfg["numeric_client_ids"]) is bool)
        require(isinstance(cfg["instructions"],str) and cfg["instructions"].strip())
        require(isinstance(cfg["base_url"],str))
        self.base = urlsplit(cfg["base_url"])
        require(self.base.scheme == "https" and self.base.hostname and not self.base.username
                and "@" not in self.base.netloc and not self.base.query and not self.base.fragment
                and "\\" not in cfg["base_url"] and self.base.port != 0)
        header = cfg["token_header"]
        require(re.fullmatch("[a-zA-Z0-9-]+", header) and header.lower() not in {
            "host","connection","content-length","transfer-encoding","accept","proxy-authorization"})
        require(isinstance(token, str) and token and token.isascii() and token.isprintable()
                and token == token.strip() and isinstance(cfg["token_prefix"],str))
        self.token = token
        self.auth = cfg["token_prefix"] + token
        require(self.auth.isascii() and self.auth.isprintable())
        size = re.fullmatch(r"([1-9][0-9]?)MB", cfg["max_response_size"])
        require(size and int(size[1]) <= 64)
        self.maximum = int(size[1]) * 1048576
        cache = re.fullmatch(r"([0-9]{1,2})MB", cfg["cache_size"])
        require(cache and int(cache[1]) <= 64)
        self.free = int(cache[1]) * 1048576
        self.saved = {}
        require(isinstance(cfg["endpoints"],dict) and cfg["endpoints"].keys() <= TOOLS.keys()
                and cfg["endpoints"])
        for name, template in cfg["endpoints"].items():
            key, kind, _ = TOOLS[name]
            require(re.fullmatch(r"(?:[a-zA-Z0-9_-]+/)+\{" + key + r"\}", template))
            validate_fields(mapping[kind])
            mandatory = {"device":{"uuid","client_id"}, "network":{"cidr"}, "client":{"client_id"}}[kind]
            require(mandatory <= mapping[kind].keys())
            if key == "hostname":
                require("hostname" in mapping[kind])
            if key == "ip":
                require("ip" in mapping[kind]["interfaces"]["fields"])
        scope = cfg.get("client_scope", {})
        require(isinstance(scope, dict) and scope.keys() <= {
            "query_parameters", "unassigned_ids", "reuse_confirmed_client", "empty_array_aliases", "instructions"})
        self.parameters = scope.get("query_parameters", {})
        require(isinstance(self.parameters, dict))
        for tool, param in self.parameters.items():
            require(tool in TOOLS and TOOLS[tool][0] != "client_id" and isinstance(param, str)
                    and re.fullmatch(r"[a-zA-Z][a-zA-Z0-9_.-]{0,63}", param) and not SECRET.search(param))
        unknown = scope.get("unassigned_ids", [])
        require(isinstance(unknown, list))
        self.unassigned = {self.identity(self.client(v)) for v in unknown}
        self.reuse = scope.get("reuse_confirmed_client", False)
        require(type(self.reuse) is bool)
        aliases = scope.get("empty_array_aliases", [])
        require(isinstance(aliases, list) and all(v in ("[]", "{}", "") for v in aliases))
        self.empty_aliases = set(aliases)
        guidance = scope.get("instructions", "")
        require(isinstance(guidance, str))
        self.definitions = [definition(n, self.reuse) for n in cfg["endpoints"]]
        self.instructions = "\n" + cfg["instructions"] + ("\n" + guidance if guidance else "")
        self.requests = 0
        self.clients = {}
        self.tables = {}

    def client(self, value):
        require(isinstance(value,str) and re.fullmatch(
            r"[0-9]{1,64}" if self.cfg["numeric_client_ids"] else r"[a-zA-Z0-9_-]{1,128}", value))
        return value

    def identity(self, value):
        return str(int(value)) if self.cfg["numeric_client_ids"] else value

    def read(self, path):
        conn = http.client.HTTPSConnection(self.base.hostname, self.base.port,
                    timeout=self.cfg["timeout_seconds"], context=ssl.create_default_context())
        try:
            conn.request("GET", self.base.path.rstrip("/") + "/" + path,
                         headers={"Accept":"application/json",self.cfg["token_header"]:self.auth})
            reply = conn.getresponse()
            if reply.status != 200:
                return "http_" + str(reply.status), None
            if reply.headers.get_content_type() != "application/json":
                return "invalid_response", None
            raw = reply.read(self.maximum + 1)
            if len(raw) > self.maximum:
                return "response_too_large", None
            return "ok", json.loads(raw.decode("utf-8-sig"))
        finally:
            conn.close()

    def project(self, obj, mapping):
        require(isinstance(obj,dict))
        row = {}
        for name, path in mapping.items():
            if isinstance(path,dict):
                children = field(obj,path["path"])
                if children is None:
                    continue
                require(isinstance(children,list))
                row[name] = [self.project(child,path["fields"]) for child in children]
                continue
            value = field(obj,path)
            if value is None or value == "":
                continue
            require(isinstance(value,(int,str)) and not isinstance(value,bool))
            text = str(value).strip()
            if not text or self.token in text or SECRET.search(text) or "://" in text and "@" in text:
                continue
            if name in {"ip","ip2","gateway"}:
                try:
                    parsed = ipaddress.ip_interface(text)
                except ValueError:
                    continue
                text = str(parsed.ip)
                if "/" in str(value):
                    row[name+"_prefix"] = parsed.network.prefixlen
            elif name == "cidr":
                text = str(ipaddress.ip_network(text,strict=False))
            if name in {"client_id","uuid","hostname","ip","ip2","cidr"}:
                require(len(text) <= self.cfg["max_field_chars"])
            row[name] = text[:self.cfg["max_field_chars"]]
        return row

    async def lookup(self, name, args):
        key, kind, _ = TOOLS[name]
        allowed = {key, "client_id", "offset", "limit"}
        if self.reuse and key != "client_id":
            allowed.add("same_client")
        require(name in self.cfg["endpoints"] and isinstance(args,dict) and args.keys() <= allowed)
        use_previous = args.get("same_client", False)
        require(type(use_previous) is bool and not (use_previous and "client_id" in args))
        for k, low in (("offset",0),("limit",1)):
            if k in args:
                require(type(args[k]) is int and low <= args[k] <= 10**8)
        client = self.client(args["client_id"]) if "client_id" in args else None
        value = {"hostname":hostname, "ip":address, "client_id":self.client}[key](args[key])
        if use_previous:
            if len(self.clients) != 1:
                return {"status":"client_required"}
            client = next(iter(self.clients.values()))
        if client is not None and self.identity(client) in self.unassigned:
            return {"status":"unassigned_client"}
        if key == "client_id" and self.mode != "telegram" and self.identity(value) not in self.clients:
            return {"status":"resolve_device_first"}
        cache_key = (name, value, client)
        if cache_key in self.saved:
            return self.saved[cache_key]
        if self.requests >= self.cfg["max_requests"]:
            return {"status":"request_limit"}
        self.requests += 1
        path = self.cfg["endpoints"][name].format(**{key:quote(value,safe="")})
        param = self.parameters.get(name) if client is not None else None
        if param:
            path += "?" + urlencode({param: client})
        status, records = await asyncio.wait_for(asyncio.to_thread(self.read,path),
                                                 self.cfg["timeout_seconds"])
        if status != "ok":
            return {"status":status}
        if isinstance(records, str) and records in self.empty_aliases:
            LOG.warning("External context nonstandard empty array tool=%s", name)
            records = []
        require(isinstance(records,list))
        rows = [self.project(obj,self.mapping[kind]) for obj in records]
        if kind != "network":
            for row in rows:
                self.client(row["client_id"])
                if kind == "device":
                    require(row.get("uuid"))
        else:
            require(all(r.get("cidr") for r in rows))
        # A scoped response must never include another customer, even alongside a valid match.
        if key == "client_id" or param:
            for row in rows:
                if "client_id" in row and self.identity(self.client(row["client_id"])) != self.identity(client):
                    return {"status":"client_mismatch"}
        if key != "client_id":
            if key == "hostname":
                rows = [r for r in rows if r.get("hostname") and hostname(r["hostname"]) == value]
            else:
                rows = [r for r in rows if any(value in (i.get("ip"),i.get("ip2"))
                        for i in r.get("interfaces",[]))]
            if client:
                rows = [r for r in rows if self.identity(r["client_id"]) == self.identity(client)]
        if not rows:
            return {"status":"no_exact_match" if records else "not_found","total":0}
        if name not in ("get_client_devices","get_client_networks") and len(rows) != 1:
            return {"status":"ambiguous","total":len(rows)}
        result = {"status":"ok","items":rows,"total":len(rows)}
        if key != "client_id":
            identifier = rows[0]["client_id"]
            identity = self.identity(identifier)
            if identity in self.unassigned:
                rows[0].pop("client_id")
                result["status"] = "unassigned_client"
            else:
                self.clients.setdefault(identity, identifier)
        if self.free:
            cost = len(dumps(result).encode("utf-8"))
            if cost <= self.free:
                self.saved[cache_key] = result
                self.free -= cost
        return result

    async def fetch(self,name,args):
        try:
            result = await self.lookup(name,args)
        except (ValueError,KeyError,TypeError,UnicodeError,RecursionError):
            result = {"status":"invalid_input_or_response"}
        except (TimeoutError,asyncio.TimeoutError):
            result = {"status":"timeout"}
        except Exception:
            result = {"status":"unavailable"}
        LOG.info("External context mode=%s tool=%s status=%s rows=%s",self.mode,
                 name if name in TOOLS else "-",result["status"],result.get("total","-"))
        return result

    async def answer(self,name,raw,budget,store=None):
        try:
            args = json.loads(raw)
        except (TypeError,ValueError,RecursionError):
            args = None
        data = await self.fetch(name,args)
        if "items" in data:
            rows = data["items"]
            if args.get("offset",0) > len(rows):
                return '{"status":"invalid_offset"}' if budget >= 27 else ""
            start = args.get("offset",0)
            limit = min(args.get("limit",self.cfg["page_size"]),self.cfg["page_size"])
            if store is not None and not start:
                handle = self.tables.get(id(data))
                if not handle:
                    index = store.add(name,data)
                    handle = index[0]["table"] if index else None
                    if handle and any(obj is data for obj in self.saved.values()):
                        self.tables[id(data)] = handle
                if handle:
                    data = {**data,"table":handle}
                    if len(rows) > limit:
                        limit = min(self.cfg["preview_rows"],limit)
            data = {**data,"offset":start,"items":rows[start:start+limit]}
            while True:
                end = start+len(data["items"])
                data["next_offset"] = end if end < len(rows) else None
                if len(dumps(data)) <= budget:
                    break
                if not data["items"]:
                    break
                data["items"].pop()
                if not data["items"] and start < len(rows):
                    data.update(status="row_exceeds_budget",next_offset=None)
        text = dumps(data)
        if len(text) <= budget:
            return text
        fallback = '{"status":"budget"}'
        return fallback if len(fallback) <= budget else ""
