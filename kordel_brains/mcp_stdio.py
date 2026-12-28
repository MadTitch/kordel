"""구독 CLI(claude·codex)와 외부 앱에게 물리는 MCP 서버(stdio).

기존 `mcp-serve`는 장부 전체를 보여 준다. 그래서 다른 건을 열어 둔 클라우드 두뇌에게 비밀 서랍의 인수인계와 검색 결과가 섞여 나갔다.
여기서는 언제나 건 하나에 묶고 원격 두뇌 자격으로만 보여 준다.

  - 실행 번호(SALLIM_RUN_ID)가 있으면 그 실행의 건에 묶는다. 실행이 끝나면 더 답하지 않는다.
  - 없으면(사용자가 다른 앱에 직접 연결한 경우) 비밀·잠긴 건을 뺀 목록만 보이고, 고른 건마다 따로 실행을 연다.
"""

from __future__ import annotations

import argparse
import base64
import json
import os
import sys
from pathlib import Path
from typing import Any, BinaryIO

from sallim_os.errors import DomainRefusal, classify_exception
from sallim_os.ledger import Ledger
from sallim_os.mcp_server import SallimMCPDispatcher

from .scope import Clearance, RunAborted, RunScope, ScopedDispatcher, ToolOutcome, canonical_tool, strict_receipt

MAX_IMAGE = 4_000_000


class ScopedMCP(SallimMCPDispatcher):
    def __init__(self, ledger: Ledger, run_id: str = "") -> None:
        super().__init__(ledger, run_id=run_id or None)
        self.client = "외부 앱"
        self.fixed = bool(run_id)
        self.d: ScopedDispatcher | None = None
        self.mine: dict[str, ScopedDispatcher] = {}  # 이 연결이 직접 연 실행(건마다 하나)
        if run_id:
            with ledger.connect() as conn:
                row = conn.execute("SELECT * FROM brain_run WHERE id = ?", (run_id,)).fetchone()
            if row is None or row["state"] != "running":
                raise RunAborted("NOT_VISIBLE", "끝났거나 없는 실행입니다.")
            self.d = ScopedDispatcher(ledger, RunScope(row["matter_id"], run_id, int(row["start_seq"]), row["adapter"], row["model_label"], Clearance.REMOTE))

    def handle_jsonrpc(self, msg: Any) -> dict[str, Any] | None:
        if isinstance(msg, dict) and msg.get("id") is not None and isinstance(msg.get("params") or {}, dict):
            p = msg.get("params") or {}
            if msg.get("method") == "initialize":
                self.client = str((p.get("clientInfo") or {}).get("name") or self.client)[:60]
            elif msg.get("method") == "tools/list" and self.d is not None and self.fixed:
                return {"jsonrpc": "2.0", "id": msg["id"], "result": {"tools": [{"name": s.name, "description": s.description, "inputSchema": s.schema} for s in self.d.specs()]}}
            elif msg.get("method") == "tools/call" and isinstance(p.get("name"), str) and p["name"]:
                return {"jsonrpc": "2.0", "id": msg["id"], "result": self._tool(p["name"], p.get("arguments") or {})}
        return super().handle_jsonrpc(msg)

    def _tool(self, name: str, args: Any) -> dict[str, Any]:
        d: ScopedDispatcher | None = None
        try:
            d = self._pick(canonical_tool(name), args if isinstance(args, dict) else {})
            o = d.call(name, args) if d is not None else ToolOutcome(True, name, self._open_matters())
        except RunAborted as exc:
            o = ToolOutcome(False, name, {"ok": False, "code": exc.code, "error": exc.message}, code=exc.code)
        except Exception as exc:
            ref = classify_exception(exc, operation=name)
            o = ToolOutcome(False, name, {"ok": False, "code": ref.code, "error": ref.message if hasattr(ref, "message") else str(ref)}, code=ref.code)
        text = o.as_text()
        content: list[dict[str, Any]] = [{"type": "text", "text": text}]
        for path in o.images:
            raw = Path(path).read_bytes() if Path(path).stat().st_size <= MAX_IMAGE else b""
            if raw:
                content.append({"type": "image", "data": base64.b64encode(raw).decode("ascii"), "mimeType": "image/png" if path.endswith(".png") else "image/jpeg"})
        if d is not None:
            d.record_egress(host=d.scope.brain, sent_bytes=sum(len(c.get("text", "").encode()) + len(c.get("data", "")) for c in content), what=o.name)
        out: dict[str, Any] = {"content": content, "isError": not o.ok}
        if self.protocol_version >= "2025-06-18":
            out["structuredContent"] = o.payload
        return out

    def _pick(self, tool: str, args: dict[str, Any]) -> ScopedDispatcher | None:
        if self.fixed:
            assert self.d is not None
            with self.ledger.connect() as conn:
                state = conn.execute("SELECT state FROM brain_run WHERE id = ?", (self.d.scope.run_id,)).fetchone()["state"]
            if state != "running":
                raise RunAborted("RUN_CLOSED", "이미 끝난 실행입니다.")
            return self.d
        want = str(args.get("matter_id") or "")
        if not want and self.d is None:
            if tool == "sallim_wake":
                return None
            raise DomainRefusal("REQUIRED_FIELD", "먼저 sallim_wake로 건 목록을 보고 matter_id를 적어 주세요.")
        if want and (self.d is None or want != self.d.scope.matter_id):
            with self.ledger.connect() as conn:
                row = conn.execute("SELECT hush, locked FROM matter WHERE id = ?", (want,)).fetchone()
            if row is None or row["hush"] or row["locked"]:
                # 없는 건과 비밀 건을 같은 말로 거절해 비밀 건이 있다는 사실도 알려 주지 않는다
                raise DomainRefusal("NOT_VISIBLE", "건을 찾을 수 없습니다.")
            if want not in self.mine:
                run = self.ledger.start_brain_run(want, "external_mcp", model_label=self.client)
                self.mine[want] = ScopedDispatcher(self.ledger, RunScope(want, run["id"], int(run["start_seq"]), "external_mcp", self.client, Clearance.REMOTE, evidence=False))
            self.d = self.mine[want]
        return self.d

    def _open_matters(self) -> dict[str, Any]:
        with self.ledger.connect() as conn:
            rows = conn.execute("SELECT id, title, status FROM matter WHERE locked = 0 AND hush = 0 ORDER BY updated_at DESC LIMIT 50").fetchall()
        return {"ok": True, "matters": [dict(r) for r in rows], "hint": "일할 건의 id를 matter_id로 적으세요."}

    def close(self) -> None:
        for d in self.mine.values():
            got = strict_receipt(self.ledger, d.scope)
            self.ledger.complete_brain_run(d.scope.run_id, got["status"] if got else "interrupted", reason="client_closed")
        self.mine.clear()


def serve(db: str | Path, *, stdin: BinaryIO | None = None, stdout: BinaryIO | None = None) -> None:
    """개행 JSON과 Content-Length 두 가지 전송을 모두 받는다."""
    fin, fout = stdin or sys.stdin.buffer, stdout or sys.stdout.buffer
    server = ScopedMCP(Ledger(db), os.environ.get("SALLIM_RUN_ID", ""))
    try:
        while line := fin.readline():
            body, framed = line.strip(), False
            if not body:
                continue
            if body.lower().startswith(b"content-length:"):
                framed = True
                size = int(body.split(b":", 1)[1])
                while fin.readline().strip():
                    pass
                body = fin.read(size)
            try:
                ans = server.handle_jsonrpc(json.loads(body))
            except ValueError:
                ans = {"jsonrpc": "2.0", "id": None, "error": {"code": -32700, "message": "Parse error"}}
            if ans is None:
                continue
            raw = json.dumps(ans, ensure_ascii=False, separators=(",", ":")).encode()
            fout.write(f"Content-Length: {len(raw)}\r\n\r\n".encode() + raw if framed else raw + b"\n")
            fout.flush()
    finally:
        server.close()


if __name__ == "__main__":
    ap = argparse.ArgumentParser(prog="kordel-mcp")
    ap.add_argument("command", nargs="?")
    ap.add_argument("--db", required=True)
    serve(ap.parse_args().db)
