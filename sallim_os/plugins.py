"""Kordel MCP client. Manifest, routes, credentials and occurrence are trusted host inputs."""
from __future__ import annotations

from contextlib import contextmanager
from dataclasses import dataclass, field
from pathlib import Path
from types import MappingProxyType
from typing import Callable
import hashlib
import json
import os
import re
import secrets
import select
import signal
import subprocess
import tempfile
import time

from .outbound import Outbound, check_scope, require
from .security_fixes import canonical, digest, screen, unlocked
from .gate import EffectSpec, PermitSpec, evaluate_gate
from .wire import LIMIT, bounded, parse, post

VERSIONS = ("2025-11-25", "2025-06-18", "2025-03-26", "2024-11-05")
NAME = re.compile(r"[A-Za-z0-9_-]{1,64}")
TOOL = re.compile(r"[A-Za-z0-9_.-]{1,128}")


def _result(messages, rid):
    for msg in messages:
        require(isinstance(msg,dict) and msg.get("jsonrpc") == "2.0")
        if "id" not in msg and str(msg.get("method","")).startswith("notifications/"):
            continue
        # Refuse sampling, elicitation, filesystem roots, unsolicited requests and mismatched IDs.
        require("method" not in msg and msg.get("id") == rid and "error" not in msg)
        require(isinstance(msg.get("result"),dict))
        return msg["result"]
    raise EOFError("MCP reply missing")


def _sse(r):
    left = LIMIT
    data = []
    while left:
        line = r.readline(left+1)
        if not line:
            break
        left -= len(line)
        require(left >= 0)
        line = line.rstrip(b"\r\n")
        if not line and data:
            yield parse(b"\n".join(data))
            data.clear()
        elif line.startswith(b"data:"):
            data.append(line[5:].lstrip(b" "))


@dataclass(frozen=True)
class HTTP:
    url: str = field(repr=False)
    bearer: str = field(default="",repr=False)
    cafile: str | None = None
    timeout: float = 6

    @property
    def pin(self):
        return digest(["http",self.url,self.bearer,self.cafile])

    @contextmanager
    def session(self, key):
        sid, version = None, None
        def exchange(msg):
            nonlocal sid, version
            headers = {"Accept":"application/json, text/event-stream"}
            if self.bearer:
                headers["Authorization"] = "Bearer " + self.bearer
            if sid:
                headers["Mcp-Session-Id"] = sid
            if version:
                headers["MCP-Protocol-Version"] = version
            if key and msg["method"] == "tools/call":
                headers["Idempotency-Key"] = key
            with post(self.url, canonical(msg).encode(), headers, timeout=self.timeout, cafile=self.cafile) as r:
                if msg["method"] == "initialize":
                    sid = r.getheader("Mcp-Session-Id")
                    if sid is not None:
                        require(re.fullmatch(r"[!-~]{1,256}",sid))
                if "id" not in msg:
                    require(r.status == 202)
                    return None
                mime = r.headers.get_content_type()
                require(mime in ("application/json","text/event-stream"))
                reply = _result(_sse(r) if mime=="text/event-stream" else [parse(bounded(r))],msg["id"])
                if msg["method"] == "initialize":
                    version = reply["protocolVersion"]
                return reply
        yield exchange


def _profile(binary, readable, work, proxy):
    # Dedicated runtime/package paths only; do not allow a home, repository, or /tmp tree.
    def literal(v):
        return json.dumps(str(v), ensure_ascii=False)
    mounts = " ".join("(subpath "+literal(v)+")" for v in readable)
    network = ""
    if proxy:
        require(type(proxy) is int and 1024 <= proxy < 65536)
        network = f'(allow network-outbound (remote ip "127.0.0.1:{proxy}"))'
    return f"""(version 1)
    (deny default)
    (allow process-exec (literal {literal(binary)}))
    (allow file-read* (subpath "/System") (subpath "/usr/lib") {mounts}
        (literal "/dev/null") (literal "/dev/random") (literal "/dev/urandom") (literal "/"))
    (allow file-map-executable (subpath "/System") (subpath "/usr/lib") {mounts})
    (allow sysctl-read)
    (allow file-read* file-write* (subpath {literal(work)}))
    {network}
    """


@dataclass(frozen=True)
class Stdio:
    argv: tuple[str,...]
    # Pin each file, never a user-controlled directory. Runtime stdlib is trusted.
    files: tuple[tuple[str,str], ...]
    runtime: str
    env: tuple[tuple[str,str], ...] = field(default=(), repr=False)
    proxy: int = 0
    timeout: float = 6

    @property
    def pin(self):
        return digest(["stdio",self.argv,self.files,self.runtime,self.env,self.proxy])

    @contextmanager
    def session(self,key):
        require(0 < self.timeout <= 60)
        binary = Path(self.argv[0]).resolve(strict=True)
        runtime = Path(self.runtime).resolve(strict=True)
        require(Path(self.argv[0]).is_absolute() and binary.is_relative_to(runtime) and
                (binary.parent == runtime / "bin" or binary == runtime))
        mounts = [binary]
        if binary != runtime:
            require(runtime not in (Path("/"),Path("/usr"),Path("/usr/local"),Path.home()))
            lib = (runtime / "lib").resolve(strict=True)
            require(lib.parent == runtime)
            mounts.append(lib)
        for path, sha in self.files:
            p = Path(path).resolve(strict=True)
            require(p.is_file() and hashlib.sha256(p.read_bytes()).hexdigest() == sha)
            mounts.append(p)
        env = dict(self.env)
        require(len(env) == len(self.env) and all(re.fullmatch("[A-Z][A-Z0-9_]{1,60}", k)
            and not k.startswith(("KORDEL","SALLIM","ORCA","CODEX","DYLD","LD_","PYTHON","HOME","PATH"))
            and not any(v in k for v in ("LEDGER","SESSION")) for k in env))
        # No shell, inherited environment, logs, file descriptors or fallback unsandboxed spawn.
        with tempfile.TemporaryDirectory(prefix="kordel-mcp-") as tmp:
            work = Path(tmp).resolve()
            proc = subprocess.Popen(["/usr/bin/sandbox-exec","-p",_profile(binary,mounts,work,self.proxy),
                    str(binary),*self.argv[1:]], cwd=work, env=env, close_fds=True, start_new_session=True,
                    stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, bufsize=0)
            try:
                deadline = time.monotonic()+self.timeout
                buf = bytearray()
                os.set_blocking(proc.stdin.fileno(), False)
                def remaining():
                    left = deadline-time.monotonic()
                    if left <= 0:
                        raise TimeoutError()
                    return left
                def messages():
                    left = LIMIT
                    while left:
                        while b"\n" not in buf:
                            if not select.select([proc.stdout],[],[],remaining())[0]:
                                raise TimeoutError()
                            chunk = os.read(proc.stdout.fileno(), min(8192,left+1))
                            if not chunk:
                                raise EOFError()
                            buf.extend(chunk)
                            require(len(buf)<=left)
                        raw, _, rest = buf.partition(b"\n")
                        buf[:] = rest
                        left -= len(raw)+1
                        yield parse(raw)
                def exchange(msg):
                    data = memoryview(canonical(msg).encode()+b"\n")
                    require(len(data)<=LIMIT)
                    while data:
                        if not select.select([],[proc.stdin],[],remaining())[1]:
                            raise TimeoutError()
                        data = data[os.write(proc.stdin.fileno(),data):]
                    if "id" in msg:
                        return _result(messages(),msg["id"])
                yield exchange
            finally:
                proc.stdin.close()
                proc.stdout.close()
                try:
                    os.killpg(proc.pid, signal.SIGKILL)
                except ProcessLookupError:
                    pass
                proc.wait(timeout=3)


@dataclass(frozen=True)
class Rule:
    via: str                         # owner-verified channel:destination
    validate: Callable[[dict],bool]  # local closed schema AND recipient policy
    kind: str = "mutating_effect"
    public_args: tuple[str,...] = () # digests of owner-allowed exact read requests
    revision: str = "1"


@dataclass(frozen=True)
class Manifest:
    name: str
    tools: dict[str,Rule]
    write: Stdio | HTTP
    read: Stdio | HTTP | None = None  # different credentials, scoped read-only at provider

    def __post_init__(self):
        require(NAME.fullmatch(self.name) and self.tools)
        require(all(TOOL.fullmatch(k) and type(v) is Rule and callable(v.validate) for k,v in self.tools.items()))
        if any(v.kind == "read_only" for v in self.tools.values()):
            require(self.read and self.read.pin != self.write.pin)
        object.__setattr__(self,"tools",MappingProxyType(dict(self.tools)))


def _invoke(transport, tool, arguments, key=None):
    with transport.session(key) as rpc:
        def call(method, params):
            return rpc(dict(jsonrpc="2.0",id=secrets.token_hex(12),method=method,params=params))
        init = call("initialize",dict(protocolVersion=VERSIONS[0],capabilities={},
                                    clientInfo={"name":"Kordel","version":"3A"}))
        require(init["protocolVersion"] in VERSIONS and isinstance(init["capabilities"].get("tools"),dict))
        rpc(dict(jsonrpc="2.0",method="notifications/initialized"))
        reply = call("tools/call",dict(name=tool,arguments=arguments))
        require(reply.get("isError",False) is False and isinstance(reply.get("content"),list))
        require(all(isinstance(x,dict) and x.get("type")=="text" and isinstance(x.get("text"),str)
                    for x in reply["content"]))
        data = {"text":[x["text"] for x in reply["content"]]}
        if "structuredContent" in reply:
            require(isinstance(reply["structuredContent"],dict))
            data["structured"] = reply["structuredContent"]
        require(len(canonical(data).encode()) <= LIMIT)
        return data


def import_external(ledger, mid, plugin, tool, data):
    require(NAME.fullmatch(plugin) and TOOL.fullmatch(tool))
    fid = "plugin:" + secrets.token_hex(16)
    source = "plugin:" + plugin
    with ledger.immediate() as db:
        unlocked(db,mid)
        seq = ledger._append_event(db,"world","channel","external_import",mid,
                                   {"id":fid,"source":source,"tool":tool,"sha256":digest(data)})
        db.execute("INSERT INTO external_fact VALUES(?,?,?,1,?,?,?,?)",
                   (fid,mid,source,tool,canonical(data),digest(data),seq))
    # This DTO is opaque, never parsed as host metadata, a contact, commands, links or prompts.
    return {"id":fid,"source":source,"grade":1,"usage":"reference_only","payload":canonical(data)}


@dataclass(frozen=True)
class PluginRoute:
    manifest: Manifest
    tool: str

    @property
    def via(self):
        return self.manifest.tools[self.tool].via

    @property
    def identity(self):
        return digest([self.manifest.name,self.tool,self.manifest.write.pin,self.via,
                       self.manifest.tools[self.tool].revision])

    def check(self,db,mid,args,certificates):
        rule = self.manifest.tools[self.tool]
        require(rule.kind != "read_only" and not certificates and type(args) is dict and rule.validate(args) is True)
        return []

    def send(self,ledger,mid,body,key):
        _invoke(self.manifest.write,self.tool,body["args"],key)
        return "accepted"


class PluginHost:
    def __init__(self, ledger, manifests, key):
        self.ledger = ledger
        routes = {}
        registry = {}
        manifests = list(manifests)
        for m in manifests:
            require(m.name not in registry)
            registry[m.name] = m
            for t in (m.read, m.write):
                if isinstance(t,Stdio):
                    for mount in [t.runtime,*(p for p,_ in t.files)]:
                        require(not any(p.resolve().is_relative_to(Path(mount).resolve())
                                        for p in (ledger.db_path,ledger.witness.path)))
            for name, rule in m.tools.items():
                if rule.kind != "read_only":
                    routes[f"plugin.{m.name}.{name}"] = PluginRoute(m,name)
        self.registry = MappingProxyType(registry)
        self.outbound = Outbound(ledger,routes,key)

    def call(self, mid, eid, cid, plugin, tool, arguments, *, occ):
        # The server binds mid/eid/cid/occ. Resident supplies only plugin, tool, arguments.
        require(plugin in self.registry and tool in self.registry[plugin].tools)
        m = self.registry[plugin]
        rule = m.tools[tool]
        require(type(arguments) is dict and len(canonical(arguments).encode()) <= 8192)
        args = json.loads(canonical(arguments))
        require(args == arguments and rule.validate(args) is True)
        verb = f"plugin.{plugin}.{tool}"
        if rule.kind != "read_only":
            return self.outbound.propose(mid,eid,cid,verb,occ,args)
        require(digest(args) in rule.public_args)
        with self.ledger.immediate() as db:
            matter,env,_ = check_scope(db,mid,eid,cid,verb,rule.via)
            require(not matter["hush"])
            screen(db,[canonical(args)])
            spec = EffectSpec("read",verb,"R0",mid,frozenset([cid]))
            permit = PermitSpec(verb,mid,frozenset([cid]),until=env["expires_at"])
            require(evaluate_gate(spec,[permit],now=time.time())[0] == "통과")
        data = _invoke(m.read,tool,args)
        return import_external(self.ledger,mid,plugin,tool,data)


@dataclass(frozen=True)
class Binding:
    matter: str
    envelope: str
    contact: str
    occurrence: str


class ResidentTools:
    """Mount list_tools / call_tool behind the local MCP server, not as a transparent proxy."""
    def __init__(self, host, bindings):
        self._host = host
        self._names = {}
        for (plugin,tool), scope in bindings.items():
            require(type(scope) is Binding and tool in host.registry[plugin].tools)
            name = "kordel."+plugin+"."+tool
            require(TOOL.fullmatch(name))
            self._names[name]=(plugin,tool,scope)

    def list_tools(self):
        result = []
        for name,(plugin,tool,_) in self._names.items():
            read = self._host.registry[plugin].tools[tool].kind == "read_only"
            result.append({"name":name,"description":"External reference only" if read else "Propose a draft only",
                           "inputSchema":{"type":"object","required":["arguments"],"additionalProperties":False,
                                          "properties":{"arguments":{"type":"object"}}}})
        return {"tools":result}

    def call_tool(self,name,payload):
        try:
            require(name in self._names and type(payload) is dict and set(payload)=={"arguments"})
            plugin,tool,b=self._names[name]
            data = self._host.call(b.matter,b.envelope,b.contact,plugin,tool,payload["arguments"],occ=b.occurrence)
            if data.get("state")=="draft":
                data={k:data[k] for k in ("id","state","digest","verb")}
            return {"isError":False,"content":[{"type":"text","text":canonical(data)}]}
        except Exception:
            # Never put credentials, server errors, paths or network exceptions on the resident wire.
            return {"isError":True,"content":[{"type":"text","text":"KORDEL_PLUGIN_DENIED_OR_UNAVAILABLE"}]}
