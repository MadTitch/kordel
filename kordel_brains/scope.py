"""두뇌 한 번의 실행이 장부에서 볼 수 있는 범위를 서버가 정하는 관문.

기존 `SallimMCPDispatcher`는 건을 지정하지 않은 wake/find/docs/read/open에서 다른 건,
특히 비밀 서랍(hush=1)의 원문까지 돌려준다. 이 모듈은 그 디스패처를 감싸서 다음을 강제한다.

  1. 건·실행번호·모델 이름은 모델이 아니라 서버가 정한다. 모델이 다른 값을 내면 거절한다.
  2. 원격 두뇌(클라우드·구독 CLI)는 비밀 서랍 건을 열 수 없다. 실행 도중 비밀로 바뀌면 즉시 끊는다.
  3. 같은 파일이 비밀 서랍에도 들어 있으면 일반 건의 사본도 원격 두뇌에는 보이지 않는다.
  4. 원격 두뇌에는 절대 경로·해시·전체 주소록처럼 답에 필요 없는 값을 보내지 않는다.
  5. 모델이 이번 실행에서 실제로 읽은 원문에 없는 값은 사실로 등록하지 못한다.
"""

from __future__ import annotations

import enum
import json
import re
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Iterable

from sallim_os.errors import DomainRefusal, classify_exception
from sallim_os.ledger import Ledger
from sallim_os.mcp_server import TOOL_DEFINITIONS, TOOL_MAP, SallimMCPDispatcher
from sallim_os.search import build_doc_handles, resolve_doc_filter

from .verify import cite
from .texts import KO, Texts
from .words import closest_span, contains_value, needs_sum, original_span, says_unknown, squash


class Clearance(str, enum.Enum):
    """두뇌에 넘긴 글자가 이 맥을 벗어나는지."""

    DEVICE = "device"  # 이 맥 안에서만 처리된다
    REMOTE = "remote"  # 글자가 외부 회사 서버로 나간다


class RunAborted(Exception):
    """모델이 고칠 수 없는 중단. 루프는 재시도하지 않고 곧바로 끝낸다."""

    def __init__(self, code: str, message: str) -> None:
        super().__init__(message)
        self.code = code
        self.message = message


class PrivacyAbort(RunAborted):
    """비밀 서랍 글자가 원격으로 나가려는 순간."""

    def __init__(self, message: str = "비밀 서랍 건은 이 맥 밖의 두뇌로 보낼 수 없습니다.") -> None:
        super().__init__("HUSH_REMOTE_FORBIDDEN", message)


# 서버가 채우므로 모델에게 보여 주지 않는 인자
BOUND_ARGS = ("matter_id", "run_id", "last_model", "model")

# 웹으로 나가는 도구: 비밀 서랍에서는 온디바이스 두뇌에게도 주지 않는다
WEB_TOOLS = frozenset({"sallim_scout_web", "sallim_browse"})

ALL_TOOLS: tuple[str, ...] = tuple(t["name"] for t in TOOL_DEFINITIONS)

# 문맥이 4천 토큰뿐인 모델용 최소 도구
TINY_TOOLS: tuple[str, ...] = ("sallim_find", "sallim_read", "sallim_table", "sallim_claim")
# 8천~3만 토큰 로컬 모델용
LOCAL_TOOLS: tuple[str, ...] = (
    "sallim_take",
    "sallim_docs",
    "sallim_find",
    "sallim_read",
    "sallim_table",
    "sallim_claim",
    "sallim_publish",
    "sallim_ask",
    "sallim_note",
    "sallim_finish",
)

# 어떤 두뇌에게도 답에 필요하지 않은 내부 값
_STRIP_ALWAYS = frozenset({"file_path", "path", "file_sha256", "sha256", "file_size", "file_mtime", "size", "mtime", "dek_id", "locked", "score", "bigrams", "stems", "elapsed_ms", "table_id_raw"})


@dataclass(frozen=True)
class RunScope:
    matter_id: str
    run_id: str
    start_seq: int
    brain: str
    model_label: str
    clearance: Clearance
    tools: tuple[str, ...] = ALL_TOOLS
    size: str = "full"  # full: 22개 도구 그대로 | small: 4B급 로컬 | tiny: 문맥 4천 토큰
    prefix: str = "sallim"
    texts: Texts = KO  # 작은 모델에게 보여 줄 도구 설명과 되돌림 글
    evidence: bool = True  # 읽은 원문에 있는 값만 사실로 받는다. 사용자가 직접 연결한 외부 앱에서는 기존 등급 규칙만 따른다

    @property
    def remote(self) -> bool:
        return self.clearance is Clearance.REMOTE


@dataclass(frozen=True)
class ToolSpec:
    """공급자 중립 도구 명세."""

    name: str
    description: str
    schema: dict[str, Any]


@dataclass
class ToolOutcome:
    ok: bool
    name: str
    payload: dict[str, Any]
    code: str = ""
    images: list[str] = field(default_factory=list)  # 이 맥 안의 이미지 경로(모델 글에는 넣지 않는다)
    cut_hint: str = KO.cut_hint

    def as_text(self, limit: int = 0) -> str:
        s = json.dumps(self.payload, ensure_ascii=False, separators=(",", ":"))
        if limit and len(s) > limit:
            return json.dumps(
                {"ok": self.ok, "truncated": True, "text": s[: max(0, limit - 160)], "hint": self.cut_hint},
                ensure_ascii=False,
            )
        return s


def canonical_tool(name: str) -> str:
    """`kordel_find`, `kordel.find`, `mcp__sallim__sallim_find` → `sallim_find` (단, `kordel_*` 정식 도구는 유지)."""
    n = str(name or "").strip()
    n = re.sub(r"^mcp__[a-z0-9_]+?__", "", n)
    n = re.sub(r"^(functions|kordel|sallim)\.", "", n)
    if n in TOOL_MAP:
        return n
    if n.startswith("kordel_"):
        cand = "sallim_" + n[len("kordel_") :]
        if cand in TOOL_MAP:
            return cand
    if n not in TOOL_MAP and f"sallim_{n}" in TOOL_MAP:
        n = f"sallim_{n}"
    return n


def _trim_schema(tool: str, schema: dict[str, Any], *, few: bool, texts: Texts = KO) -> dict[str, Any]:
    props = {k: v for k, v in (schema.get("properties") or {}).items() if k not in BOUND_ARGS}
    if few:
        props = {k: v for k, v in props.items() if k in _FEW_ARGS.get(tool, props)}
        props = {k: {**v, "description": texts.args[f"{tool}.{k}"]} if f"{tool}.{k}" in texts.args else v for k, v in props.items()}
    out: dict[str, Any] = {"type": "object", "additionalProperties": False, "properties": props}
    req = [r for r in schema.get("required") or [] if r in props]
    if req:
        out["required"] = req
    return out


# 작은 모델은 선택 인자까지 모두 채우려다 틀린다. 정말 고를 것만 묻고 나머지(자리표·문서 번호·개수)는 서버가 채운다.
_FEW_ARGS = {
    "sallim_take": (),
    "sallim_docs": (),
    "sallim_find": ("query",),
    "sallim_read": ("doc", "start"),
    "sallim_table": ("table",),
    "sallim_claim": ("key", "value"),
    "sallim_publish": ("occ", "template"),
    "sallim_ask": ("question", "options"),
    "sallim_note": ("note",),
    "sallim_finish": ("hypothesis", "todos"),
}

# 사실을 화면·제안에 쓰는 도구. 들고 있던 사실이 먼저 장부에 있어야 한다.
_USES_FACTS = frozenset({"sallim_publish", "sallim_fix", "sallim_op_propose", "sallim_effect_propose", "sallim_export_doc"})



class ScopedDispatcher:
    """한 건·한 실행에 묶인 도구 창구. 모든 두뇌는 이 창구로만 장부에 닿는다."""

    def __init__(self, ledger: Ledger, scope: RunScope, *, verifier: Any = None, request: str = "") -> None:
        self.ledger = ledger
        self.scope = scope
        self.verifier = verifier  # 작은 두뇌에게만 붙인다(verify.ModelVerifier)
        self.request = request  # 주인이 한 말 그대로
        self.verified: bool | None = None  # 결론이 근거 검사를 통과했는가. 검사하지 않았으면 None
        self.proofs: dict[str, str] = {}  # fact_id -> 근거 문장
        self.unsummed: list[str] = []  # 합계를 물었는데 단가만 적혀 있던 문장
        self._finish_refused = False
        self._last_proof = ""
        self._held: dict[str, tuple[dict[str, Any], str]] = {}  # 임시 번호 -> (등록 인자, 근거 문장). 결론 검사를 기다리는 사실
        self._real: dict[str, str] = {}  # 임시 번호 -> 장부의 fact_id
        self.inner = SallimMCPDispatcher(ledger, run_id=scope.run_id)
        self.seen: dict[int, tuple[str, str, str]] = {}  # block_id -> (blob_id, anchor, text)
        self.fact_ids: list[str] = []
        self.ask_ids: list[str] = []
        self.known: list[str] = []  # 앞서 등록된 사실값. 이번 실행이 근거 없이 지어낸 숫자를 가릴 때 쓴다
        self.finish_payload: dict[str, Any] | None = None
        self.calls: list[dict[str, Any]] = []
        self.withheld_docs = 0
        row = self._matter_row()
        self._refuse_if_hidden(row)
        allowed = [t for t in scope.tools if t in TOOL_MAP]
        if row["hush"]:
            allowed = [t for t in allowed if t not in WEB_TOOLS]
        self.allowed: tuple[str, ...] = tuple(allowed)

    # ── 공개 창구 ────────────────────────────────────────────────

    def specs(self) -> list[ToolSpec]:
        out = []
        for name in self.allowed:
            d = TOOL_MAP[name]
            few = self.scope.size != "full"
            desc = self.scope.texts.tools.get(f"{name}:{self.scope.size}") or self.scope.texts.tools.get(name) if few else ""
            desc = desc or d["description"]
            out.append(ToolSpec(self.public_name(name), desc, _trim_schema(name, d["inputSchema"], few=few, texts=self.scope.texts)))
        return out

    def public_name(self, canonical: str) -> str:
        return canonical.replace("sallim_", f"{self.scope.prefix}_", 1)

    def assert_live(self) -> None:
        """도구 호출 직전과 네트워크 전송 직전에 매번 장부를 다시 본다."""
        self._refuse_if_hidden(self._matter_row())

    def doc_name(self, blob_id: str) -> str:
        with self.ledger.connect() as conn:
            row = conn.execute("SELECT path FROM blob WHERE id = ? AND matter_id = ?", (blob_id, self.scope.matter_id)).fetchone()
        return Path(row["path"]).name if row else ""

    def earlier_requests(self) -> list[list[str]]:
        """이 건에서 앞서 받은 요청, 가까운 실행부터. 실행마다 [주인이 한 말, 작은 두뇌가 풀어 쓴 말]이다."""
        with self.ledger.connect() as conn:
            rows = conn.execute(
                "SELECT s.run_id, s.detail_json FROM run_step s JOIN brain_run r ON r.id = s.run_id WHERE r.matter_id = ? AND r.id != ? AND s.tool = 'request' ORDER BY s.id DESC LIMIT 8",
                (self.scope.matter_id, self.scope.run_id),
            ).fetchall()
        runs: dict[str, list[str]] = {}
        for r in rows:
            runs.setdefault(r["run_id"], []).insert(0, str(json.loads(r["detail_json"]).get("text") or ""))
        return list(runs.values())

    def record_egress(self, *, host: str, sent_bytes: int, what: str) -> None:
        """이 맥을 떠난 글자의 양과 목적지를 실행 기록에 남긴다(내용은 남기지 않는다)."""
        self.ledger.record_run_step(
            self.scope.run_id, "egress", "ok", object_type="host", object_id=host, detail={"bytes": sent_bytes, "what": what, "clearance": self.scope.clearance.value}
        )

    def call(self, name: str, args: Any) -> ToolOutcome:
        canon = canonical_tool(name)
        self.assert_live()
        try:
            if canon not in self.allowed:
                raise DomainRefusal(
                    "INVALID_ARGUMENT",
                    f"이 두뇌에게 열린 도구가 아닙니다: {name}",
                    fix_hint="available_tools에 있는 이름만 부르세요.",
                    context={"available_tools": [self.public_name(t) for t in self.allowed]},
                )
            clean = self._bind(canon, args)
            if canon == "sallim_claim" and self.verifier is not None:
                payload, images = self._hold(clean), []
            else:
                payload, images = self._project(canon, self.inner.call_tool(canon, clean))
            outcome = ToolOutcome(True, canon, payload, images=images, cut_hint=self.scope.texts.cut_hint)
        except RunAborted:
            raise
        except Exception as exc:  # DomainRefusal 포함: 모델이 고칠 수 있는 거절
            ref = classify_exception(exc, operation=canon)
            outcome = ToolOutcome(False, canon, self._refusal_payload(ref), code=ref.code)
        self.calls.append({"tool": canon, "ok": outcome.ok, "code": outcome.code})
        return outcome

    # ── 서버 결속 ────────────────────────────────────────────────

    def _matter_row(self) -> dict[str, Any]:
        with self.ledger.connect() as conn:
            row = conn.execute("SELECT id, title, locked, hush, status FROM matter WHERE id = ?", (self.scope.matter_id,)).fetchone()
        if row is None:
            raise RunAborted("NOT_VISIBLE", "건을 찾을 수 없습니다.")
        return dict(row)

    def _refuse_if_hidden(self, row: dict[str, Any]) -> None:
        if row["locked"]:
            raise RunAborted("NOT_VISIBLE", "잠긴 서랍은 어떤 두뇌도 열 수 없습니다.")
        if row["hush"] and self.scope.remote:
            raise PrivacyAbort()

    def _bind(self, canon: str, args: Any) -> dict[str, Any]:
        if args is None:
            args = {}
        if not isinstance(args, dict):
            raise DomainRefusal("INVALID_ARGUMENT", "도구 인자는 JSON 객체여야 합니다.")
        schema = TOOL_MAP[canon]["inputSchema"]
        props: dict[str, Any] = schema.get("properties") or {}
        a = {k: v2 for k, v in args.items() if (v2 := _coerce(props.get(k), v)) is not None}

        given = a.pop("matter_id", None)
        if given and given != self.scope.matter_id:
            raise DomainRefusal("CROSS_MATTER_FORBIDDEN", "이 실행은 지금 열린 건 하나만 다룰 수 있습니다.", fix_hint="matter_id를 빼고 다시 부르세요.")
        a.pop("run_id", None)
        if "matter_id" in props:
            a["matter_id"] = self.scope.matter_id
        if "last_model" in props:
            a["last_model"] = self.scope.model_label
        if canon == "sallim_note":
            a["model"] = self.scope.model_label
        if canon == "sallim_finish":
            a["run_id"] = self.scope.run_id
            self._check_conclusion(a)
            # 검사에서 떨어져 버린 사실의 임시 번호(new1)는 장부에 없으므로 뺀다
            ids = [i for x in a.pop("verified_fact_ids", None) or [] if not re.fullmatch(r"new\d+", i := self._real.get(x, x))]
            if ids or self.fact_ids:
                a["verified_fact_ids"] = ids or list(self.fact_ids)  # 이번 실행이 실제로 등록한 것만
        elif canon in _USES_FACTS and self._held and not self._settle():
            raise self._not_the_answer()

        visible = self._visible_blobs()
        if canon == "sallim_find":
            want = self._resolve_docs(a.get("docs"), visible) if a.get("docs") else sorted(visible)
            if not want:
                raise DomainRefusal("NO_SUCH_DOC", "이 건에서 읽을 수 있는 문서가 없습니다.")
            a["docs"] = want
            a.setdefault("limit", 3 if self.scope.size == "tiny" else 5)
            if self.scope.size == "tiny":
                a["limit"] = min(int(a["limit"]), 4)
                a["max_chars"] = 160
        elif canon in ("sallim_read", "sallim_reindex", "sallim_look"):
            spec = a.get("doc") or a.pop("blob_id", None)
            if not spec:
                raise DomainRefusal("REQUIRED_FIELD", "doc(문서 번호)을 적어 주세요.")
            a["doc"] = self._resolve_docs(str(spec), visible)[0]
            if canon == "sallim_read" and self.scope.size == "tiny":
                a["max_chars"] = 1100
        elif canon == "sallim_open":
            if a.get("block_id") is not None:
                self._require_blocks([int(a["block_id"])], visible)
            elif a.get("blob_id") is not None:
                a["blob_id"] = self._resolve_docs(str(a["blob_id"]), visible)[0]
        elif canon == "sallim_open_batch":
            a["ids"] = self._require_blocks([int(x) for x in a.get("ids") or []], visible, partial=True)
        elif canon == "sallim_table":
            self._require_table(str(a.get("table") or ""), visible)
        elif canon == "sallim_match":
            self._require_table(str(a.get("left") or "").rsplit(".", 1)[0], visible)
            r = a.get("right")
            a["right"] = self._resolve_docs(r, visible) if r else sorted(visible)
        elif canon == "sallim_fix":
            self._require_fact(str(a.get("fact_id") or ""))
        elif canon == "sallim_claim" and self.scope.evidence:
            self._ground_claim(a, visible)
        elif canon == "sallim_claim" and a.get("source_blob_id"):
            a["source_blob_id"] = self._resolve_docs(str(a["source_blob_id"]), visible)[0]
        elif canon == "sallim_ask":
            a.setdefault("about", str(a.get("question", ""))[:40] or "확인")
            a.setdefault("options", ["예", "아니요"])
        return a

    def _visible_blobs(self) -> set[str]:
        """원격 두뇌에게는 비밀·잠긴 서랍에 같은 내용이 있는 문서를 뺀 목록을 준다."""
        with self.ledger.connect() as conn:
            rows = conn.execute("SELECT id, sha256 FROM blob WHERE matter_id = ?", (self.scope.matter_id,)).fetchall()
            tainted: set[str] = set()
            if self.scope.remote:
                tainted = {
                    r["sha256"]
                    for r in conn.execute(
                        "SELECT DISTINCT b.sha256 FROM blob b JOIN matter m ON m.id = b.matter_id WHERE (m.hush = 1 OR m.locked = 1) AND m.id <> ?",
                        (self.scope.matter_id,),
                    ).fetchall()
                }
        self.withheld_docs = sum(1 for r in rows if r["sha256"] in tainted)
        return {r["id"] for r in rows if r["sha256"] not in tainted}

    def _resolve_docs(self, spec: Any, visible: set[str]) -> list[str]:
        got = resolve_doc_filter(self.ledger, spec, matter_id=self.scope.matter_id) or set()
        ok = sorted(got & visible)
        if not ok:
            if got:
                raise DomainRefusal("NOT_VISIBLE", "이 문서는 비밀 서랍에도 들어 있어 온디바이스 두뇌만 읽을 수 있습니다.")
            handles, _ = build_doc_handles(self.ledger, matter_id=self.scope.matter_id)
            raise DomainRefusal("NO_SUCH_DOC", f"문서를 찾을 수 없습니다: {spec}", context={"have": [handles[b] for b in handles if b in visible][:12]})
        return ok

    def _require_blocks(self, ids: list[int], visible: set[str], *, partial: bool = False) -> list[int]:
        if not ids:
            raise DomainRefusal("REQUIRED_FIELD", "블록 번호를 적어 주세요.")
        with self.ledger.connect() as conn:
            rows = conn.execute(f"SELECT id, blob_id FROM block WHERE id IN ({','.join('?' * len(ids))})", tuple(ids)).fetchall()
        mine = {int(r["id"]) for r in rows if r["blob_id"] in visible}
        good = [i for i in ids if i in mine]
        if not good or (not partial and len(good) != len(ids)):
            # 남의 건 블록과 없는 블록을 같은 말로 거절해 존재 여부도 알려 주지 않는다
            raise DomainRefusal("NOT_VISIBLE", "이 건에서 볼 수 없는 블록입니다.")
        return good

    def _require_table(self, spec: str, visible: set[str]) -> None:
        m = re.fullmatch(r"[Tt](\d+)", spec.strip())
        if not m:
            return  # 이름·D1!시트 형태는 matter_id로 이미 좁혀진다
        with self.ledger.connect() as conn:
            row = conn.execute("SELECT blob_id FROM doc_table WHERE id = ?", (int(m.group(1)),)).fetchone()
        if row is None or row["blob_id"] not in visible:
            raise DomainRefusal("NO_SUCH_TABLE", f"표를 찾을 수 없습니다: {spec}")

    def _require_fact(self, fact_id: str) -> None:
        with self.ledger.connect() as conn:
            row = conn.execute("SELECT matter_id FROM fact WHERE id = ?", (fact_id,)).fetchone()
        if row is None or row["matter_id"] != self.scope.matter_id:
            raise DomainRefusal("NOT_VISIBLE", "이 건에서 볼 수 없는 사실입니다.")

    def _ground_claim(self, a: dict[str, Any], visible: set[str]) -> None:
        """값이 이번 실행에서 읽은 원문에 실제로 있을 때만 등록하고, 자리표는 원문 것으로 바로잡는다."""
        value = str(a.get("value", ""))
        want_blob = None
        if a.get("source_blob_id"):
            want_blob = self._resolve_docs(str(a["source_blob_id"]), visible)[0]
        hits = [(bid, v) for bid, v in self.seen.items() if contains_value(v[2], value) and v[0] in visible and (want_blob is None or v[0] == want_blob)]
        if not hits and self.verifier is not None:
            for bid, v in self.seen.items():
                if v[0] in visible and (want_blob is None or v[0] == want_blob) and (span := closest_span(v[2], value)):
                    value, hits = span, [(bid, v)]
                    break
        if not hits:
            raise DomainRefusal(
                "EVIDENCE_REQUIRED",
                self.scope.texts.unread.format(value=str(a.get("value", ""))[:40]),
                fix_hint=self.scope.texts.unread_hint.format(p=self.scope.prefix),
            )
        anchor = squash(a.get("anchor", ""))
        best = next((h for h in hits if anchor and anchor in squash(h[1][1])), hits[0])
        if self.verifier is not None:
            # 값이 여러 문장에 있으면 이름까지 맞는 문장을 찾는다
            tries = [best, *(h for h in hits if h is not best)][:3]
            best = next((h for h in tries if self.verifier.claim_ok(str(a.get("key") or ""), value, self.doc_name(h[1][0]), h[1][1], h[1][2])), None)
            if best is None:
                raise DomainRefusal(
                    "EVIDENCE_REQUIRED",
                    self.scope.texts.other.format(key=str(a.get("key") or "")[:30], text=tries[0][1][2][:120]),
                    fix_hint=self.scope.texts.retry_hint.format(p=self.scope.prefix),
                )
        a["value"] = original_span(best[1][2], value)
        a["source_blob_id"] = best[1][0]
        a["anchor"] = best[1][1]
        a.pop("grade", None)
        self._last_proof = cite(self.doc_name(best[1][0]), best[1][1], best[1][2])

    def _hold(self, a: dict[str, Any]) -> dict[str, Any]:
        """검사를 받는 두뇌의 사실은 결론 검사까지 통과한 뒤에 장부에 적는다. 장부에는 사실을 무르는 기능이 없다."""
        for tmp, (old, _) in self._held.items():
            if old == a:
                return {"ok": True, "fact_id": tmp}
        tmp = f"new{len(self._held) + len(self._real) + 1}"
        self._held[tmp] = (a, self._last_proof)
        return {"ok": True, "fact_id": tmp}

    def _settle(self) -> bool:
        """들고 있던 사실이 정말 요청의 답인지 묻고, 맞으면 장부에 적고 아니면 모두 버린다."""
        held, self._held = self._held, {}
        if not held:
            return bool(self.fact_ids)
        if not self.verifier.answer_ok(self.request, [*self.proofs.values(), *(proof for _, proof in held.values())]):
            return False
        for tmp, (a, proof) in held.items():
            self._last_proof = proof
            self._real[tmp] = self._project("sallim_claim", self.inner.call_tool("sallim_claim", a))[0]["fact_id"]
        return True

    def odd_numbers(self, text: str) -> list[str]:
        """글에 나온 숫자 가운데 이번에 읽은 원문에도 요청에도 없는 것. 지어냈거나 모델이 계산한 값이다."""
        shown = [v[2] for v in self.seen.values()] + [v[1] for v in self.seen.values()] + [self.request, *self.known]
        hay = [squash(t).replace(",", "") for t in shown]
        out = []
        for n in dict.fromkeys(re.findall(r"\d[\d,]*(?:\.\d+)?", text)):
            bare = n.rstrip(",.").replace(",", "")
            if len(bare) < 2 or re.search(rf"[DT]{re.escape(bare)}\b", text):  # 한 자리 숫자와 문서 번호는 뜻이 없다
                continue
            if not any(contains_value(t, bare) for t in hay):
                out.append(n.rstrip(",."))
        return out

    def unsettled(self) -> list[str]:
        """멈춘 실행이 다음 두뇌에게 넘길, 아직 장부에 적지 않은 근거 문장."""
        return [self.scope.texts.to_check.format(proof=proof) for _, proof in self._held.values()]

    def _not_the_answer(self) -> DomainRefusal:
        return DomainRefusal(
            "EVIDENCE_REQUIRED",
            self.scope.texts.not_the_answer,
            fix_hint=self.scope.texts.retry_hint.format(p=self.scope.prefix),
        )

    def _check_conclusion(self, a: dict[str, Any]) -> None:
        """처음 걸리면 돌려보내고, 그 뒤에도 근거를 대지 못하면 '미확인'으로 적는다."""
        if self.verifier is None:
            return
        t = self.scope.texts
        if self._held or self.fact_ids:
            lines = [*self.proofs.values(), *(proof for _, proof in self._held.values())]
            if needs_sum(self.request, lines):
                # 문서에는 단가만 있다. 되물어도 달라지지 않으므로 바로 '미확인'으로 적고, 합계라는 이름의 사실은 버린다
                self.unsummed, self._held, self.verified = list(dict.fromkeys(lines))[:3], {}, False
                a["hypothesis"] = "[미확인] " + str(a.get("hypothesis") or "")
                return
            self.verified = self._settle()
            odd = self.odd_numbers(str(a.get("hypothesis") or ""))
            if self.verified and not odd:
                return
            refusal = DomainRefusal("EVIDENCE_REQUIRED", t.odd.format(n=", ".join(odd)), fix_hint=t.odd_hint) if self.verified else self._not_the_answer()
        elif not self._finish_refused and (self.ask_ids or not self.seen or says_unknown(str(a.get("hypothesis") or ""))):
            return  # 주인에게 되물었거나, 읽은 글이 없거나, '문서에 없다'는 결론이면 댈 근거가 없다
        else:
            refusal = DomainRefusal("EVIDENCE_REQUIRED", t.no_evidence, fix_hint=t.no_evidence_hint.format(p=self.scope.prefix))
        if not self._finish_refused:
            self._finish_refused = True
            raise refusal
        self.verified = False
        a["hypothesis"] = "[미확인] " + str(a.get("hypothesis") or "")

    # ── 결과 줄이기 ──────────────────────────────────────────────

    def _remember(self, block_id: Any, blob_id: Any, anchor: Any, text: Any) -> None:
        """모델에게 실제로 보여 준 글자만 쌓는다. 등록할 수 있는 근거는 이것뿐이다."""
        if block_id is None or not blob_id:
            return
        shown = str(text or "")
        prev = self.seen.get(int(block_id))
        if prev is not None:
            shown = prev[2] if shown in prev[2] else shown if prev[2] in shown else f"{prev[2]}\n{shown}"
        self.seen[int(block_id)] = (str(blob_id), str(anchor or ""), shown)

    def _project(self, canon: str, res: dict[str, Any]) -> tuple[dict[str, Any], list[str]]:
        images: list[str] = []
        handles, _ = build_doc_handles(self.ledger, matter_id=self.scope.matter_id)
        tiny = self.scope.size == "tiny"
        c = self.scope.size != "full"

        if canon == "sallim_wake":
            me = [m for m in res.get("matters") or [] if m.get("id") == self.scope.matter_id]
            return {"ok": True, "matter": me[0] if me else None, "wake": _lean_wake(res.get("wake"), tiny)}, images

        if canon == "sallim_take":
            visible = self._visible_blobs()
            out = dict(res)
            out["docs"] = [self._doc_row(d) for d in res.get("docs") or [] if d.get("blob_id") in visible]
            out["facts"] = self._facts(res.get("facts") or [], visible)
            self.known += [str(f.get("value") or "") for f in out["facts"]]
            allowed_contacts = {cid for e in res.get("envelopes") or [] for cid in e.get("contacts") or []}
            out["contacts"] = [x for x in res.get("contacts") or [] if x.get("id") in allowed_contacts]
            out["wake"] = _lean_wake(res.get("wake"), tiny)
            if c:
                out = {k: v for k, v in out.items() if v not in (None, [], "", 0, False) and k not in ("facts_truncated", "facts_count")}
            if self.scope.remote and self.withheld_docs:
                out["withheld"] = f"비밀 서랍과 겹치는 문서 {self.withheld_docs}개는 온디바이스 두뇌만 읽습니다."
            return _strip(out), images

        if canon == "sallim_docs":
            visible = self._visible_blobs()
            rows = [self._doc_row(d) for d in res.get("docs") or [] if d.get("blob_id") in visible]
            return {"ok": True, "total": len(rows), "docs": rows}, images

        if canon == "sallim_find":
            hits = []
            for h in res.get("hits") or []:
                row = {"block_id": h.get("block_id"), "doc": handles.get(h.get("blob_id"), h.get("doc")), "anchor": self.scope.texts.place(h.get("anchor")) if c else h.get("anchor"), "text": h.get("snippet") or h.get("text")}
                if not c:
                    row.update({"name": h.get("file_name"), "kind": h.get("kind"), "q": h.get("q"), "table": h.get("table"), "source_changed": h.get("source_changed")})
                self._remember(h.get("block_id"), h.get("blob_id"), h.get("anchor"), row["text"])
                hits.append(row)
            return {"ok": True, "match": res.get("match"), "total": res.get("total"), "hits": hits}, images

        if canon in ("sallim_read", "sallim_open"):
            blocks = res.get("blocks") if "blocks" in res else [res.get("block")]
            rows = []
            for b in blocks or []:
                if not b:
                    continue
                bid = b.get("block_id") or b.get("id")
                blob = b.get("blob_id") or res.get("blob_id")
                self._remember(bid, blob, b.get("anchor"), b.get("text"))
                row = {"block_id": bid, "anchor": self.scope.texts.place(b.get("anchor")) if c else b.get("anchor"), "text": b.get("text")}
                if not c:
                    row.update({k: b.get(k2) for k, k2 in (("kind", "kind"), ("q", "q"), ("ord", "ord")) if b.get(k2) is not None})
                rows.append(row)
            blob0 = res.get("blob_id") or ((res.get("block") or {}).get("blob_id"))
            out = {"ok": True, "doc": handles.get(blob0, res.get("doc")), "blocks": rows, "source_changed": res.get("source_changed")}
            nxt = res.get("next") if "next" in res else res.get("next_cursor")
            if nxt is not None:
                out["next_start"] = nxt
            if not c:
                out["name"] = res.get("name")
                out["total"] = res.get("total")
            return out, images

        if canon == "sallim_open_batch":
            items = []
            for it in res.get("items") or []:
                bid = it.get("block_id")
                with self.ledger.connect() as conn:
                    r = conn.execute("SELECT blob_id FROM block WHERE id = ?", (bid,)).fetchone()
                blob = r["blob_id"] if r else ""
                self._remember(bid, blob, it.get("anchor"), it.get("text"))
                for near in it.get("context") or []:
                    self._remember(near.get("block_id"), blob, near.get("anchor"), near.get("text"))
                row = _strip(dict(it))
                row["doc"] = handles.get(blob, it.get("doc"))
                items.append(row)
            return {"ok": True, "returned": len(items), "items": items, "not_returned": res.get("not_returned") or []}, images

        if canon == "sallim_table":
            tid = re.sub(r"\D", "", str(res.get("table_id") or "0"))
            with self.ledger.connect() as conn:
                r = conn.execute("SELECT blob_id, name FROM doc_table WHERE id = ?", (int(tid or 0),)).fetchone()
            if r is not None:
                cols = res.get("columns") or []
                for row in res.get("rows") or []:
                    self.seen[-(int(tid) * 100000 + int(row[0]))] = (r["blob_id"], f"{r['name']} {row[0]}행", " | ".join(str(x) for x in row[1:]))
                res = dict(res)
                res["doc"] = handles.get(r["blob_id"], res.get("doc"))
                if tiny:
                    res = {"ok": True, "table": res.get("table"), "columns": cols, "total": res.get("total"), "rows": (res.get("rows") or [])[:12]}
            return _strip(res), images

        if canon == "sallim_claim":
            fid = str(res.get("fact_id") or "")
            if fid and fid not in self.fact_ids:
                self.fact_ids.append(fid)
            self.proofs[fid] = self._last_proof
            return {"ok": True, "fact_id": fid, "grade": res.get("grade")}, images

        if canon == "sallim_ask":
            aid = str(res.get("ask_id") or "")
            if aid and aid not in self.ask_ids:
                self.ask_ids.append(aid)
            return {"ok": True, "ask_id": aid, "state": self.scope.texts.waiting}, images

        if canon == "sallim_look":
            if res.get("image_path"):
                images.append(str(res["image_path"]))
            out = {k: res.get(k) for k in ("ok", "kind", "name", "page", "page_count", "width", "height", "source_changed") if k in res}
            out["doc"] = handles.get(res.get("blob_id"), res.get("doc"))
            return out, images

        if canon == "sallim_finish":
            self.finish_payload = dict(res)
            return {"ok": True, "status": res.get("status"), "receipt": f"wake:{res.get('wake_id')}"}, images

        if canon == "sallim_export_doc":
            return _strip(res, keep_path=not self.scope.remote), images
        return _strip(res), images

    def _doc_row(self, d: dict[str, Any]) -> dict[str, Any]:
        row = {"doc": d.get("doc"), "name": d.get("name"), "units": d.get("units")}
        if d.get("table_names"):
            row["tables"] = d["table_names"]
        if d.get("ingest_status") not in (None, "indexed"):
            row["status"] = d["ingest_status"]
        if d.get("source_changed"):
            row["source_changed"] = True
        return row

    def _facts(self, facts: Iterable[dict[str, Any]], visible: set[str]) -> list[dict[str, Any]]:
        if not self.scope.remote:
            return [dict(f) for f in facts]
        ids = [f["id"] for f in facts]
        if not ids:
            return []
        with self.ledger.connect() as conn:
            src = {r["id"]: r["source_blob_id"] for r in conn.execute(f"SELECT id, source_blob_id FROM fact WHERE id IN ({','.join('?' * len(ids))})", tuple(ids)).fetchall()}
        return [dict(f) for f in facts if not src.get(f["id"]) or src[f["id"]] in visible]

    def _refusal_payload(self, ref: DomainRefusal) -> dict[str, Any]:
        d = ref.to_dict()
        d["allowed_next_calls"] = [self.public_name(t) for t in d.get("allowed_next_calls") or [] if t in self.allowed]
        out = {k: d[k] for k in ("ok", "code", "error", "fix_hint", "allowed_next_calls", "retry") if k in d}
        if (say := self.scope.texts.refused) and self.scope.size != "full" and re.search(r"[가-힣]", f"{out.get('error')}{out.get('fix_hint')}") and ref.code != "EVIDENCE_REQUIRED":
            out["error"] = say.get(ref.code, say[""])
            out.pop("fix_hint", None)
        if d.get("context"):
            out["context"] = _strip(d["context"])
        return out


def _coerce(schema: Any, value: Any) -> Any:
    """작은 모델이 자주 내는 자료형 실수만 고친다. 뜻을 바꾸는 추측은 하지 않는다."""
    if value is None or not isinstance(schema, dict):
        return value
    t = schema.get("type")
    if isinstance(value, str):
        s = value.strip()
        if s == "":
            return None
        if t == "integer" and re.fullmatch(r"-?\d+", s):
            value = int(s)
        elif t == "number" and re.fullmatch(r"-?\d+(\.\d+)?", s):
            value = float(s)
        elif t == "boolean" and s.lower() in ("true", "false"):
            value = s.lower() == "true"
        elif t in ("array", "object"):
            try:
                parsed = json.loads(s)
            except ValueError:
                parsed = None
            if t == "array":
                value = parsed if isinstance(parsed, list) else [s]
            elif isinstance(parsed, dict):
                value = parsed
    elif t == "integer" and isinstance(value, float) and value.is_integer():
        value = int(value)
    elif t == "array" and not isinstance(value, (list, dict)):
        value = [value]
    if t == "integer" and isinstance(value, int) and not isinstance(value, bool):
        lo, hi = schema.get("minimum"), schema.get("maximum")
        value = max(lo, value) if lo is not None else value
        value = min(hi, value) if hi is not None else value
    if t == "array" and value == []:
        return None
    return value


def _lean_wake(w: Any, tiny: bool) -> Any:
    if not isinstance(w, dict):
        return None
    keep = ("hypothesis", "last_model", "status", "handoff_reason", "verified_facts", "verified_fact_ids", "open_proposals", "todos", "context", "created_at")
    out = {k: w[k] for k in keep if w.get(k) not in (None, "", [], {})}
    if tiny:
        ctx = out.pop("context", None) or {}
        out = {k: out[k] for k in ("hypothesis", "last_model", "todos") if k in out}
        if ctx.get("todos"):
            out["todos"] = ctx["todos"][:4]
        out["hypothesis"] = str(out.get("hypothesis", ""))[:400]
    return _strip(out)


def _strip(obj: Any, *, keep_path: bool = False) -> Any:
    if isinstance(obj, dict):
        return {k: _strip(v, keep_path=keep_path) for k, v in obj.items() if k not in _STRIP_ALWAYS or (keep_path and k == "path")}
    if isinstance(obj, list):
        return [_strip(v, keep_path=keep_path) for v in obj]
    return obj


# ── 마감 영수증 ──────────────────────────────────────────────────


def strict_receipt(ledger: Ledger, scope: RunScope) -> dict[str, Any] | None:
    """이번 실행이 직접 남긴 정상 마감만 인정한다.

    기존 `get_run_finish_receipt`는 실행번호가 비어 있는 다른 기록이나 '중단' 상태도 마감으로 받아 준다.
    """
    with ledger.connect() as conn:
        row = conn.execute(
            """
            SELECT * FROM wake
            WHERE run_id = ? AND matter_id = ? AND event_seq > ? AND status IN ('completed', 'waiting_owner')
            ORDER BY id DESC LIMIT 1
            """,
            (scope.run_id, scope.matter_id, scope.start_seq),
        ).fetchone()
    return dict(row) if row is not None else None


def leave_handoff(ledger: Ledger, scope: RunScope, *, hypothesis: str, fact_ids: list[str], reason: str, todos: list[str] | None = None) -> None:
    """끝내지 못한 실행의 진행분을 다음 두뇌에게 남긴다. 상태는 언제나 '중단'이다."""
    try:
        ledger.save_wake(
            scope.matter_id,
            hypothesis=(hypothesis or "진행 중 멈춤")[:1200],
            verified_fact_ids=fact_ids,
            open_proposals=[],
            last_model=scope.model_label,
            handoff_reason=reason[:200],
            actor="system",
            run_id=scope.run_id,
            status="interrupted",
            todos=todos or [],
            validate_refs=True,
        )
    except Exception:  # 인계 기록 실패가 원래 오류를 가리면 안 된다
        pass
