"""One-shot transport. Explicit owner-configured endpoints, no proxy, redirect, reconnect or SDK retries."""
from __future__ import annotations

import http.client
import json
import socket
import ssl
import threading
from contextlib import contextmanager
from urllib.parse import urlsplit

from .outbound import require

LIMIT = 256 * 1024


def parse(raw):
    def unique(pairs):
        d = dict(pairs)
        require(len(d) == len(pairs))
        return d
    def invalid(*_):
        raise ValueError("invalid JSON")
    return json.loads(raw.decode("utf-8"), object_pairs_hook=unique, parse_constant=invalid)


@contextmanager
def post(url, body, headers, *, timeout=6, cafile=None):
    u = urlsplit(url)
    require(u.hostname and not u.fragment and u.username is None and u.password is None and "\\" not in url)
    require(0 < timeout <= 60 and len(body) <= LIMIT)
    if u.scheme == "https":
        ctx = ssl.create_default_context(cafile=cafile)
        ctx.minimum_version = ssl.TLSVersion.TLSv1_2
        conn = http.client.HTTPSConnection(u.hostname, u.port or 443, timeout=timeout, context=ctx)
    else:
        require(u.scheme == "http" and u.hostname in ("127.0.0.1","::1"))
        conn = http.client.HTTPConnection(u.hostname, u.port or 80, timeout=timeout)
    timer = None
    try:
        conn.connect()
        sock = conn.sock
        def stop():
            try:
                sock.shutdown(socket.SHUT_RDWR)
            except OSError:
                pass
        timer = threading.Timer(timeout, stop)
        timer.daemon = True
        timer.start()
        conn.request("POST", (u.path or "/") + ("?" + u.query if u.query else ""), body,
                     {"Content-Type":"application/json", **headers})
        with conn.getresponse() as r:
            require(200 <= r.status < 300, "unacknowledged HTTP request")
            yield r
    finally:
        if timer:
            timer.cancel()
            timer.join()
        conn.close()


def bounded(response):
    data = response.read(LIMIT+1)
    require(len(data) <= LIMIT and response.length in (0,None))
    return data
