"""Outbound routes and paired-device protocol. Instantiate only in the trusted writer."""
from __future__ import annotations

import hashlib
import hmac
import json
import os
import re
import secrets
import smtplib
import sqlite3
import ssl
import stat
import subprocess
import tempfile
import time
from contextlib import closing
from dataclasses import dataclass, field
from email.message import EmailMessage
from email.policy import SMTP
from email.utils import formatdate
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import urlsplit

from . import native
from .exporter import verify_certificate
from .outbound import require
from .plugins import import_external
from .security_fixes import canonical, digest, unlocked
from .wire import LIMIT, bounded, parse, post


def _text(args, *other):
    require(type(args) is dict and set(args) == {"text",*other})
    require(all(type(v) is str and v.strip() and "\0" not in v for v in args.values()))
    require(len(args["text"].encode("utf-16-le")) <= 8192)


def _certified(db, mid, certs):
    require(len(certs) <= 8 and len(set(certs)) == len(certs))
    total = 0
    files = []
    for cid in certs:
        r = db.execute("""SELECT c.*,e.out_dir,e.files_json FROM export_cert c JOIN export_record e
                         ON c.export_id=e.id AND e.matter_id=c.matter_id AND e.spec_sha256=c.spec_sha256
                         WHERE c.id=? AND c.matter_id=? AND c.verdict='pass' AND e.verdict='pass'""",
                       (cid,mid)).fetchone()
        require(r)
        c = json.loads(r["cert_json"])
        path = Path(r["file_path"])
        require(path.name == r["file_name"] and path.parent == Path(r["out_dir"])
                and path.resolve(strict=True) == path and c["schema"] == "sallim.export_cert/1")
        require(not verify_certificate(c) and c["verdict"] == "pass" and c["format"] == r["format"]
                and c["spec_sha256"] == r["spec_sha256"] and c["cert_sha256"] == r["cert_sha256"]
                and cid == "cert:" + c["cert_sha256"][:12] and c["prev_cert"] == r["prev_cert_sha256"])
        require(any(f["cert_id"] == cid and f["path"] == str(path) and f["sha256"] == r["file_sha256"]
                    and f["cert_sha256"] == c["cert_sha256"] and f["verdict"] == "pass"
                    for f in json.loads(r["files_json"])))
        require(c["file"] == dict(name=path.name, bytes=r["file_bytes"], sha256=r["file_sha256"]))
        total += r["file_bytes"]
        require(0 < r["file_bytes"] and total <= 12*1024*1024)
        with os.fdopen(os.open(path,os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK),"rb") as src:
            require(stat.S_ISREG(os.fstat(src.fileno()).st_mode))
            data = src.read(r["file_bytes"]+1)
        require(len(data) == r["file_bytes"] and hashlib.sha256(data).hexdigest() == r["file_sha256"])
        files.append((path.name, r["file_sha256"], data))
    require(len({n.casefold() for n,_,_ in files}) == len(files))
    return files


_MAIL_SCRIPT = """
ObjC.import('Foundation')
const input = $.NSFileHandle.fileHandleWithStandardInput.readDataToEndOfFile;
const x = JSON.parse(ObjC.unwrap($.NSString.alloc.initWithDataEncoding(input,$.NSUTF8StringEncoding)));
const mail = Application('com.apple.mail');
const message = mail.OutgoingMessage({subject:x.subject,content:x.text,sender:x.sender,visible:true});
mail.outgoingMessages.push(message);
message.toRecipients.push(mail.ToRecipient({address:x.to}));
for (const path of x.attachments) message.attachments.push(mail.Attachment({fileName:Path(path)}));
mail.activate();
"""


def open_mail_draft(sender, to, args, files):
    with tempfile.TemporaryDirectory(prefix="kordel-mail-") as tmp:
        paths = []
        for name, _, data in files:
            p = Path(tmp) / name
            with p.open("xb") as out:
                out.write(data)
            paths.append(str(p))
        raw = canonical(dict(sender=sender,to=to,attachments=paths,**args)).encode()
        subprocess.run(["/usr/bin/osascript","-l","JavaScript","-e",_MAIL_SCRIPT],
                       input=raw,timeout=30,check=True,capture_output=True,env={})
    return "draft_opened"


def handoff_clipboard(text):
    # Local-only plain text. No accessibility automation, keystrokes, or automatic paste.
    require(type(text) is str and 0 < len(text.encode()) <= 16384 and "\0" not in text)
    subprocess.run([str(native.ensure_native_binary()),"handoff-clipboard"], input=text.encode(),
                   timeout=10,check=True,capture_output=True,env={})
    return "handoff"


@dataclass(frozen=True)
class EmailChannelAdapter:
    host: str
    sender: str
    to: str
    port: int = 465
    user: str = field(default="",repr=False)
    password: str = field(default="",repr=False)
    cafile: str | None = None
    timeout: float = 8
    mode: str = "smtp_tls"

    @property
    def via(self):
        return "email:" + self.to

    @property
    def identity(self):
        return [self.mode,self.sender,self.host,self.port,digest([self.user,self.cafile])]

    def check(self,db,mid,args,certificates):
        _text(args,"subject")
        require(self.mode in ("smtp_tls","mail_draft") and 0 < self.timeout <= 60)
        require(bool(self.user) == bool(self.password))
        require(not re.search(r"[\r\n]",args["subject"]))
        for addr in (self.sender,self.to):
            require(re.fullmatch(r"[A-Za-z0-9_+.-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,63}",addr))
        return [[name,sha] for name,sha,_ in _certified(db,mid,certificates)]

    def send(self,ledger,mid,body,key):
        args = body["args"]
        with ledger.connect() as db:
            db.execute("BEGIN")
            unlocked(db,mid)
            files = _certified(db,mid,body["certificates"])
        require([[name,sha] for name,sha,_ in files] == body["files"])
        if self.mode == "mail_draft":
            return open_mail_draft(self.sender,self.to,args,files)
        msg = EmailMessage(policy=SMTP)
        msg["From"],msg["To"],msg["Subject"] = self.sender,self.to,args["subject"]
        msg["Date"] = formatdate(localtime=False,usegmt=True)
        msg["Message-ID"] = f"<{key}@{self.sender.split('@')[1]}>"
        msg.set_content(args["text"],charset="utf-8",cte="base64")
        for name,_,data in files:
            msg.add_attachment(data,maintype="application",subtype="octet-stream",filename=name)
        ctx = ssl.create_default_context(cafile=self.cafile)
        ctx.minimum_version = ssl.TLSVersion.TLSv1_2
        with smtplib.SMTP_SSL(self.host,self.port,local_hostname="kordel.invalid",
                               timeout=self.timeout,context=ctx) as smtp:
            if self.user:
                smtp.login(self.user,self.password)
            require(not smtp.send_message(msg,from_addr=self.sender,to_addrs=[self.to]))
        return "accepted"


@dataclass(frozen=True)
class _JSON:
    url: str = field(repr=False)
    target: str
    cafile: str | None = None
    timeout: float = 6

    @property
    def via(self):
        return self.channel + ":" + self.target

    @property
    def identity(self):
        return [self.channel,self.target,digest([self.url,self.cafile])]

    def check(self,db,mid,args,certificates):
        _text(args)
        require(not certificates and self.target and 0 < self.timeout <= 60)
        u = urlsplit(self.url)
        require(u.scheme == "https" or (u.scheme=="http" and u.hostname in ("127.0.0.1","::1")))
        return []

    def send(self,ledger,mid,body,key):
        raw = canonical(self.payload(body["args"])).encode()
        headers = {"Idempotency-Key":key}
        with post(self.url,raw,headers,cafile=self.cafile,timeout=self.timeout) as r:
            self.ack(bounded(r))
        return "accepted"


class TelegramAdapter(_JSON):
    channel = "telegram"

    @classmethod
    def bot(cls, token, chat):
        require(re.fullmatch(r"\d+:[\w-]+",token,flags=re.ASCII))
        return cls("https://api.telegram.org/bot"+token+"/sendMessage",str(chat))

    def payload(self,args):
        require(re.fullmatch(r"-?\d+",self.target))
        return {"chat_id":self.target,"text":args["text"],"link_preview_options":{"is_disabled":True}}

    def ack(self,raw):
        reply = parse(raw)
        require(reply["ok"] is True and type(reply["result"]["message_id"]) is int
                and str(reply["result"]["chat"]["id"]) == self.target)


class SlackWebhookAdapter(_JSON):
    channel = "slack"

    def payload(self,args):
        # Destination is fixed by Slack's incoming webhook. Never allow a channel override.
        return {"text":args["text"],"mrkdwn":False,"unfurl_links":False,"unfurl_media":False}

    def ack(self,raw):
        require(raw.strip() == b"ok")


HEX = re.compile("[0-9a-f]{64}")
ID = re.compile("[A-Za-z0-9_-]{1,128}")


def mac(secret,verb,path,device,ts,nonce,key,raw):
    require(type(secret) is bytes and len(secret) >= 32)
    material = "\n".join(("KORDEL1",verb,path,device,ts,nonce,key,hashlib.sha256(raw).hexdigest()))
    return hmac.digest(secret,material.encode("ascii"),"sha256").hex()


@dataclass(frozen=True)
class SignedWebhookAdapter(_JSON):
    secret: bytes = field(default=b"",repr=False)
    device: str = "webhook"
    channel = "signed"
    expected = "accepted"

    @property
    def identity(self):
        return [*super().identity,self.device,hashlib.sha256(self.secret).hexdigest()]

    def check(self,db,mid,args,certificates):
        super().check(db,mid,args,certificates)
        require(len(self.secret)>=32 and ID.fullmatch(self.device))
        return []

    def payload(self,args):
        return {"target":self.target,**args}

    def request(self,payload,key):
        u = urlsplit(self.url)
        require(HEX.fullmatch(key) and ID.fullmatch(self.device) and not u.query
                and re.fullmatch("/[A-Za-z0-9/_-]+",u.path))
        raw = canonical(payload).encode()
        nonce = secrets.token_hex(16)
        ts = str(int(time.time()))
        def sign(method,data):
            return mac(self.secret,method,u.path,self.device,ts,nonce,key,data)
        headers = {"Idempotency-Key":key,"X-Kordel-Time":ts,"X-Kordel-Nonce":nonce,
                   "X-Kordel-Device":self.device,"X-Kordel-Signature":sign("POST",raw)}
        with post(self.url,raw,headers,cafile=self.cafile,timeout=self.timeout) as r:
            reply = bounded(r)
            require(r.status==200 and hmac.compare_digest(sign("ACK",reply),r.getheader("X-Kordel-Signature","")))
            require(parse(reply) == {"key":key,"status":self.expected})
        return self.expected

    def send(self,ledger,mid,body,key):
        return self.request(self.payload(body["args"]),key)


class KakaoCompanionBridge(SignedWebhookAdapter):
    channel = "kakao"
    expected = "remote_input_submitted"

    def check(self,db,mid,args,certificates):
        _text(args,"reply_to")
        super().check(db,mid,{"text":args["text"]},certificates)
        require(ID.fullmatch(self.target) and ID.fullmatch(args["reply_to"]) and self.url.endswith("/v1/reply"))
        return []


@dataclass(frozen=True)
class ClipboardHandoff:
    target: str

    @property
    def identity(self):
        return ["handoff_clipboard",self.target]

    @property
    def via(self):
        return "kakao:" + self.target

    def check(self,db,mid,args,certificates):
        _text(args)
        require(not certificates)
        return []

    def send(self,ledger,mid,body,key):
        return handoff_clipboard(body["args"]["text"])


def notification_sink(ledger, mid):
    def receive(payload):
        _text(payload,"target","reply_to")
        require(ID.fullmatch(payload["target"]) and ID.fullmatch(payload["reply_to"]))
        import_external(ledger,mid,"kakao","notification",payload)
        return "accepted"
    return receive


class CompanionActions:
    """Device reference model: pre-enrolled opaque conversations only, live reply actions only."""
    def __init__(self, pending):
        self.pending = pending

    def __call__(self, payload):
        _text(payload,"target","reply_to")
        token = payload["reply_to"]
        room, expiry, invoke = self.pending[token]
        require(payload["target"] == room and time.time() < expiry)
        del self.pending[token]
        invoke(payload["text"])
        return "remote_input_submitted"


def signed_server(address, store, device, secret, endpoints, *, tls=None):
    """One paired device per listener, only on loopback or a TLS-protected tailnet interface."""
    import ipaddress
    addr = ipaddress.ip_address(address[0])
    require(addr.version==4 and (addr.is_loopback or
            (addr in ipaddress.ip_network("100.64.0.0/10") and isinstance(tls,ssl.SSLContext))))
    require(ID.fullmatch(device) and len(secret)>=32 and str(store)!=":memory:")
    with closing(sqlite3.connect(store)) as db:
        db.execute("""CREATE TABLE IF NOT EXISTS consumed(nonce TEXT PRIMARY KEY,
                       slot TEXT UNIQUE NOT NULL, reply TEXT UNIQUE, ts INTEGER NOT NULL) STRICT""")
    class Handler(BaseHTTPRequestHandler):
        def log_message(self,*_):
            pass

        def do_POST(self):
            try:
                def header(name):
                    values = self.headers.get_all(name,[])
                    require(len(values)==1)
                    return values[0]
                path = self.path
                require(path in endpoints and header("Content-Type") == "application/json")
                require(header("X-Kordel-Device")==device and not self.headers.get_all("Transfer-Encoding"))
                ts,nonce,key,sig = map(header,("X-Kordel-Time","X-Kordel-Nonce","Idempotency-Key","X-Kordel-Signature"))
                length = int(header("Content-Length"))
                require(0<length<=LIMIT and re.fullmatch(r"[0-9]{10}",ts) and abs(time.time()-int(ts))<=60)
                require(re.fullmatch("[0-9a-f]{32}",nonce) and HEX.fullmatch(key) and HEX.fullmatch(sig))
                raw = self.rfile.read(length)
                def sign(verb,data):
                    return mac(secret,verb,path,device,ts,nonce,key,data)
                require(len(raw)==length and hmac.compare_digest(sig,sign("POST",raw)))
                data = parse(raw)
                require(type(data) is dict and abs(time.time()-int(ts))<=60)
                reply_token = data["reply_to"] if path=="/v1/reply" else None
                # Consume before invoking RemoteInput; crash/restart or timeout must not re-run it.
                with closing(sqlite3.connect(store)) as db:
                    db.execute("PRAGMA synchronous=FULL")
                    db.execute("INSERT INTO consumed VALUES(?,?,?,?)",(nonce,key,reply_token,int(ts)))
                    db.commit()
                status = endpoints[path](data)
                response = canonical({"key":key,"status":status}).encode()
                signature = sign("ACK",response)
            except Exception:
                self.send_response(403)
                self.send_header("Content-Length","0")
                self.end_headers()
                return
            self.send_response(200)
            self.send_header("Content-Type","application/json")
            self.send_header("X-Kordel-Signature",signature)
            self.send_header("Content-Length",str(len(response)))
            self.end_headers()
            self.wfile.write(response)

    class Listener(ThreadingHTTPServer):
        daemon_threads = False
        def get_request(self):
            sock, peer = super().get_request()
            sock.settimeout(6)
            if tls:
                sock = tls.wrap_socket(sock,server_side=True)
            return sock, peer
    return Listener(address, Handler)
