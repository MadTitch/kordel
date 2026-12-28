"""작은 모델용 방식: 서버가 찾고, 모델은 줄만 고른다.

문맥이 4,096토큰뿐인 Apple 내장 모델과, 도구 호출이 서툰 작은 로컬 모델이 함께 쓴다. 모델에게 맡기는 일은 짧은 네 가지뿐이고,
서로 편들지 않도록 모두 새 대화에서 묻는다: 답이 적힌 줄 고르기, 그 줄이 정말 그 질문의 답인지 판정하기, 값만 잘라 내기,
요약할 때 중요한 줄 고르기. 찾기, 사실 등록, 마감 영수증은 서버가 한다. 찾기로 나오지 않으면 글이 적은 건은 통째로 읽힌다.

모델이 '답이 맞다'고 해도 그것만으로는 확정하지 않는다. 질문의 낱말이 그 줄에 다 있는지 글자로 한 번 더 보고(`Work.sure`),
확인되지 않으면 그 문장을 보여 주기만 한다. 그러면 라우터가 더 큰 두뇌에게 넘긴다.
"""

from __future__ import annotations

import re
import time
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Callable, Protocol

from sallim_os.ledger import Ledger
from sallim_os.search import search_blocks

from .scope import RunScope, ScopedDispatcher, strict_receipt
from .texts import KO, Texts
from .verify import heading
from .words import column_name, contains_value, drops_limit, faithful, full_value, is_name, key_words, mentions, needs_sum, off_target, original_span, related, root, says_unknown, sentence, spelled_out, squash, telling_words, without_amounts, yes_or_no


class Stopped(Exception):
    """모델이 멈췄다. code는 FoundationModels의 오류 이름이거나 exited·timeout이다."""

    def __init__(self, code: str, message: str = "") -> None:
        super().__init__(f"{code}: {message}")
        self.code = code
        self.message = message


DEAD = ("exited", "timeout")  # 모델이 죽었다. 나머지 까닭은 보여 준 글을 거절한 것이라 다르게 보여 주면 된다


class Reader(Protocol):
    """모델에게 거는 부탁. 부를 때마다 새 대화다."""

    def ask(self, rule: str, text: str, schema: dict[str, Any], *, max_tokens: int, timeout: float) -> dict[str, Any]: ...

    def fits(self, question: str, name: str, anchor: str, text: str, timeout: float) -> bool: ...

    def seems(self, question: str, name: str, anchor: str, text: str, timeout: float) -> bool: ...


WORDS_SCHEMA = {"type": "object", "required": ["words"], "properties": {"words": {"type": "array", "minItems": 1, "maxItems": 2, "items": {"type": "string"}}}}
QUESTION_SCHEMA = {"type": "object", "required": ["question"], "properties": {"question": {"type": "string"}}}


def _pick_schema(t: Texts) -> dict[str, Any]:
    props = {"line": {"type": "integer", "minimum": 0, "maximum": 60, "description": t.line}, **{k: {"type": "string", "description": getattr(t, k)} for k in ("quote", "label", "answer")}}
    return {"type": "object", "x-order": list(props), "required": list(props), "properties": props}


def _value_schema(t: Texts) -> dict[str, Any]:
    return {"type": "object", "required": ["value"], "properties": {"value": {"type": "string", "description": t.value}}}


def _lines_schema(n: int) -> dict[str, Any]:
    return {"type": "object", "required": ["lines"], "properties": {"lines": {"type": "array", "minItems": 1, "maxItems": n, "items": {"type": "integer", "minimum": 1, "maximum": 99}}}}


def titled(name: str, anchor: str) -> str:
    """그 줄이 무엇에 대한 글인지 알려 주는 말: 파일 이름과 제목."""
    return f"{Path(name).stem} {heading(anchor)}"


# ── 이 방식으로 할 수 있는 일인가 ─────────────────────────────

_DIGEST = re.compile(r"요약(?:해|\s*좀|\s*부탁|\W*$)|간추려|추려\s?(?:줘|주)|핵심만|(?<!환불 )정리(?:해|\s*좀)\s*(?:줘|주)|한눈에|\b(?:summar(?:y|i[sz]e)|overview|key points|main points|tl;?dr)\b", re.I)
_MAKE = re.compile(r"(?:써|작성해|만들어|고쳐|번역해|비교해|분석해|검토해)\s?(?:줘|주|봐|달)|초안|^\W*(?:please\s+|can you\s+)?(?:draft|write|rewrite|translate|compare|analy[sz]e)\b", re.I)

_OFFER = re.compile(r"(?:줘|줘요|주나|주나요|주니|줍니까)\s*\?+\s*$")  # '물에 빠진 노트북도 고쳐 줘?'는 부탁이 아니라 그렇게 해 주는지 묻는 말이다


def kind_of(prompt: str) -> str:
    """find: 문서에서 답 찾기 · digest: 요약 · make: 새 글 쓰기(이 방식으로는 못 한다)."""
    return "make" if _MAKE.search(prompt) and not _OFFER.search(prompt) else "digest" if _DIGEST.search(prompt) else "find"


@dataclass
class Work:
    reader: Reader
    d: ScopedDispatcher
    prompt: str
    emit: Callable[[dict[str, Any]], None]
    deadline: float
    t: Texts = KO
    evidence: list[dict[str, Any]] = field(default_factory=list)
    meta: dict[str, Any] = field(default_factory=dict)
    fallen: list[dict[str, Any]] = field(default_factory=list)  # 모델이 답으로 골랐지만 확인에서 떨어진 줄

    def tool(self, name: str, args: dict[str, Any]) -> dict[str, Any]:
        self.emit({"type": "tool_call", "tool": name, "args": args})
        o = self.d.call(name, args)
        self.emit({"type": "tool_result", "tool": name, "ok": o.ok, "code": o.code})
        return o.payload

    def left(self) -> float:
        return max(1.0, self.deadline - time.monotonic())

    def answers(self, name: str, anchor: str, text: str) -> bool:
        """이 문장이 이 질문의 답인가. 답을 고른 대화와 섞이지 않게 따로 묻는다.

        물은 이름이 이 줄에는 없고 다른 문서나 표의 다른 행에 있으면 묻지 않고 거절한다. 'Priya의 시급'에 보트 대여료를 답하는 일을 막는다.
        """
        if text.lstrip().startswith("#"):
            return False  # 제목은 무엇에 대한 글인지 알려 줄 뿐 답이 아니다
        self.meta["checks"] = self.meta.get("checks", 0) + 1
        here = f"{text} {titled(name, anchor)}"
        astray = any(self._elsewhere(k, name) for k in telling_words(self.prompt) if not mentions(here, k))
        ok = not astray and self.reader.fits(self.prompt, name, anchor, text, self.left())
        if not ok:
            self.fallen.append({"name": name, "anchor": anchor, "text": text, "astray": astray})
        return ok

    def sure(self, line: dict[str, Any]) -> bool:
        """모델이 답이라고 한 줄을 사실로 적어도 되는가. 모델이 아니라 글자로 정한다.

        질문의 알맹이 낱말이 모두 이 줄(모자라면 그 제목)에 있고, 이 건에서 그런 줄이 이것 하나뿐이어야 한다. 작은 모델은 두 번을 물어도
        스무 번에 한 번쯤 비슷한 문장에 속는다('레슨은 어디서 해?'에 발표회 장소). 장부의 사실은 다음 두뇌가 그대로 믿으므로 여기서 막는다.
        """
        mine, full = squash(line["text"]), set()
        for k in telling_words(self.prompt):
            for h in search_blocks(self.d.ledger, root(k), matter_id=self.d.scope.matter_id, limit=50).get("hits") or []:
                if spelled_out(self.prompt, str(h["text"]), titled(str(h["file_name"]), str(h["anchor"]))):
                    full.add(squash(h["text"]))
        return mine in full and all(t in mine for t in full)

    def closest(self) -> dict[str, Any] | None:
        """확인에서 떨어진 줄 가운데 주인이 볼 만한 것. 여럿이면 그 줄들만 놓고 모델에게 다시 고르게 한다."""
        if not self.fallen:
            return None
        best = self.fallen[0]
        if len(self.fallen) > 1:
            try:
                best = _choose(self, self.fallen)[0] or best
            except Stopped:
                pass  # 참고로 보여 줄 문장이라 고르지 못해도 마감은 그대로 한다
        return best if self._worth_showing(best) else None

    def _worth_showing(self, n: dict[str, Any]) -> bool:
        """작은 모델은 '안 된다'가 답인 문장을 답이 아니라고 하기 쉽다.

        '강아지 돼?'에 'Dogs are not allowed'를 골라 놓고 없다고만 하지 않도록, 된다·안 된다로 답할 질문이면 늘 보여 주고 나머지는 한 번 느슨하게 묻는다.
        """
        if related(self.prompt, n["text"]):
            return True
        return not n["astray"] and (yes_or_no(self.prompt) or self.reader.seems(self.prompt, n["name"], n["anchor"], n["text"], self.left()))

    def _elsewhere(self, word: str, name: str) -> bool:
        found = hits_with(self.d, word)
        if not found or any(n == name and " | " not in t for n, t in found):
            return False  # 같은 글의 다른 문장에 나오면 글 전체가 그 이름에 대한 것일 수 있어 판정에 맡긴다
        return is_name(word, self.prompt, [t for _, t in found])

    def value(self, text: str) -> str:
        """사실로 등록할 짧은 값. 원문에 없는 값을 내거나 모델이 멈추면 문장 전체를 값으로 쓴다."""
        try:
            v = str(self.reader.ask(self.t.cutter, self.t.cut.format(text=text, q=self.prompt), _value_schema(self.t), max_tokens=60, timeout=self.left()).get("value") or "")
        except Stopped as exc:
            if exc.code in DEAD:
                raise
            v = ""
        v = " ".join(v.split()).strip(" .\"'")
        return original_span(text, v) if v and len(v) < 0.8 * len(text) and contains_value(text, v) else text[:300]

    def reword(self, rule: str, text: str) -> str:
        """이어 묻는 짧은 말을 혼자서도 뜻이 통하게 푼다. 모델이 멈추면 원래 말로 계속한다."""
        try:
            return str(self.reader.ask(rule, text, QUESTION_SCHEMA, max_tokens=80, timeout=self.left()).get("question") or "")
        except Stopped as exc:
            if exc.code in DEAD:
                raise
            return ""


def hits_with(d: ScopedDispatcher, word: str) -> list[tuple[str, str]]:
    """이 건의 문서에서 그 낱말이 실제로 든 줄: (파일 이름, 글)."""
    hits = search_blocks(d.ledger, word, matter_id=d.scope.matter_id, limit=20, max_chars=600).get("hits") or []
    found = [(str(h.get("file_name") or ""), str(h.get("text") or "")) for h in hits]
    return [(n, t) for n, t in found if mentions(f"{t} {Path(n).stem}", word)]


def lines_with(d: ScopedDispatcher, word: str) -> list[str]:
    return [t for _, t in hits_with(d, word)]


# ── 찾아서 답하기 ─────────────────────────────────────────────


WINDOW = 2400  # 한 번에 보여 줄 글자 수. 4,096토큰 안에 규칙과 답까지 들어가야 한다
SMALL = 3 * WINDOW  # 건의 글이 이만큼 안이면 통째로 읽힌다


def grounded(w: Work) -> tuple[str, bool]:
    """서버가 찾고, 모델은 줄을 고르고, 따로 한 번 더 맞는지 묻는다."""
    queries = [w.prompt]
    asked: set[int] = set()
    for turn in range(3):
        if turn == 2:
            # 문서가 다른 낱말을 쓰면('작은 개'와 '소형견') 찾기로는 나오지 않는다. 글이 적으면 다 읽히고, 많으면 비슷한 말을 한 번 받아 더 찾는다.
            if (rest := _whole_matter(w)) is not None:
                return _read_through(w, rest)
            r = w.reader.ask(w.t.role, w.t.words.format(q=w.prompt), WORDS_SCHEMA, max_tokens=60, timeout=w.left())
            queries = [str(x) for x in r.get("words") or []][:2]
        if turn != 1:
            for q in queries:
                _gather(w, q)
        # 첫 바퀴는 가장 잘 맞는 문서 하나만 보여 준다. 여러 문서를 섞으면 작은 모델이 남의 값을 가져온다.
        docs = list(dict.fromkeys(e["doc"] for e in w.evidence))[: 1 if turn == 0 else None]
        lines = {e["block_id"] for e in w.evidence if e["doc"] in docs}
        if lines <= asked:
            continue  # 새로 보여 줄 줄이 없으면 같은 문서를 다시 묻지 않는다
        asked |= lines
        try:
            done = _look(w, sorted((e for e in w.evidence if e["doc"] in docs), key=lambda e: (docs.index(e["doc"]), e["block_id"])))
        except Stopped as exc:
            # 안전장치가 멀쩡한 문장을 막을 때가 있다. 같은 문장도 옆에 놓인 글이 달라지면 통과하므로, 글이 적으면 통째로 다시 읽힌다
            if exc.code in DEAD or (rest := _whole_matter(w)) is None:
                raise
            return _read_through(w, rest)
        if done:
            return done
    return w.t.unknown, False


def _look(w: Work, lines: list[dict[str, Any]], tries: int = 2) -> tuple[str, bool] | None:
    """이 글을 보여 주고, 모델이 고른 줄을 확정할지 보여 주기만 할지 정한다. 더 찾아봐야 하면 None."""
    got = _pick(w, lines, tries)
    if not got:
        return None
    line, said = got
    if needs_sum(w.prompt, [line["text"]]):
        w.meta["needs_sum"] = spot(w.t, line)
        return w.t.no_sum, False
    if not w.sure(line):
        w.meta["likely"] = spot(w.t, line)
        return w.t.unknown, False
    return _confirm(w, line, said), bool(w.d.fact_ids)


def _whole_matter(w: Work) -> list[list[dict[str, Any]]] | None:
    """건의 글이 적으면 모든 줄을 한 번에 보여 줄 만큼씩 나눠 돌려준다. 많으면 None."""
    refused = {e["block_id"] for e in w.evidence if e.get("no")}
    docs = w.tool("sallim_docs", {"limit": 30}).get("docs") or []
    if len(docs) >= 30:
        return None
    lines: list[dict[str, Any]] = []
    left = SMALL
    for x in docs:
        res = w.tool("sallim_read", {"doc": x["doc"], "max_chars": SMALL})
        for b in res.get("blocks") or []:
            if text := " ".join(str(b.get("text") or "").split()):
                left -= len(text)
                lines.append({"block_id": b["block_id"], "doc": x["doc"], "name": x["name"], "anchor": b["anchor"], "text": text})
        if left < 0 or res.get("next_start"):
            return None
    return _split([e for e in lines if e["block_id"] not in refused], WINDOW)


def _read_through(w: Work, parts: list[list[dict[str, Any]]]) -> tuple[str, bool]:
    """토막마다 답이 있는 줄을 고르게 한다. 안전장치에 걸린 토막은 더 잘게 나눠 다시 보여 준다."""
    tries = 2 if len(parts) == 1 else 1
    stop: Stopped | None = None
    unseen = False
    for _ in range(12):  # 모두 걸리더라도 십여 초 안에 끝난다
        if not parts:
            break
        lines = parts.pop(0)
        try:
            if done := _look(w, lines, tries):
                return done
        except Stopped as exc:
            if exc.code in DEAD:
                raise
            docs = list(dict.fromkeys(e["doc"] for e in lines))
            smaller = [[e for e in lines if e["doc"] == doc] for doc in docs] if len(docs) > 1 else [lines[: len(lines) // 2], lines[len(lines) // 2 :]] if len(lines) > 1 else []
            parts += smaller  # 아직 안 본 글부터 다 보고 나서 잘게 나눈 것을 본다
            stop, unseen = exc, unseen or not smaller
    if stop and (unseen or parts):
        raise stop  # 끝내 못 본 글이 있으면 여기서 '없다'고 끝내지 않는다
    return w.t.unknown, False


def _gather(w: Work, query: str) -> None:
    have = {e["block_id"] for e in w.evidence}
    res = w.tool("sallim_find", {"query": query, "limit": 6, "max_chars": 400})
    if not res.get("hits") and (plain := without_amounts(query)) not in ("", query):
        res = w.tool("sallim_find", {"query": plain, "limit": 6, "max_chars": 400})
    ids = [h["block_id"] for h in res.get("hits") or [] if h["block_id"] not in have]
    if not ids:
        return
    for it in w.tool("sallim_open_batch", {"ids": ids, "context": 3, "max_chars": 9000}).get("items") or []:
        for b in [*(it.get("context") or []), it]:
            if b["block_id"] not in have and str(b.get("text") or "").strip():
                have.add(b["block_id"])
                w.evidence.append({"block_id": b["block_id"], "doc": it["doc"], "name": it.get("name") or "", "anchor": b["anchor"], "text": " ".join(str(b["text"]).split())})


def _pick(w: Work, pool: list[dict[str, Any]], tries: int) -> tuple[dict[str, Any], dict[str, Any]] | None:
    """줄을 고르게 하고, 고른 줄이 정말 질문의 답인지 새 대화에서 따로 묻는다. 아니면 그 줄을 빼고 다시. (고른 줄, 모델이 적은 것)"""
    for _ in range(tries):
        lines: list[dict[str, Any]] = []
        used = 0
        for e in pool:
            if e.get("no"):
                continue
            if used + len(e["text"]) > WINDOW:
                break
            lines.append(e)
            used += len(e["text"]) + 12
        if not lines:
            return None
        e, said = _choose(w, lines)
        if e is None:
            return None
        if w.answers(e["name"], e["anchor"], e["text"]):
            return e, said
        e["no"] = True
    return None


def _choose(w: Work, lines: list[dict[str, Any]]) -> tuple[dict[str, Any] | None, dict[str, Any]]:
    """번호를 붙여 보여 주고 답이 적힌 줄 하나를 고르게 한다. (고른 줄, 모델이 적은 것)"""
    said = w.reader.ask(w.t.role, f"{_numbered(w.t, lines)}\n\n{w.t.ask.format(q=w.prompt)}", _pick_schema(w.t), max_tokens=220, timeout=w.left())
    n, quote = int(said.get("line") or 0), str(said.get("quote") or "").strip()
    if not 1 <= n <= len(lines):
        return None, said
    e = lines[n - 1]
    return e if contains_value(e["text"], quote) else next((x for x in lines if contains_value(x["text"], quote)), e), said


def _confirm(w: Work, e: dict[str, Any], said: dict[str, Any]) -> str:
    """값을 사실로 적고 주인에게 할 말을 돌려준다."""
    answer = str(said.get("answer") or "")
    value = w.value(e["text"])
    if off_target(e["text"], value, w.prompt, answer):
        value = e["text"][:300]  # 어느 값인지 가릴 수 없으면 문장째 적는다
    w.tool("sallim_claim", {"key": _label(w, e, value, str(said.get("label") or "")), "value": full_value(e["text"], value), "anchor": e["anchor"], "source_blob_id": e["doc"]})
    return f"{honest(w, answer, e, value)}\n{w.t.source}: {spot(w.t, e)}"


def _label(w: Work, e: dict[str, Any], value: str, said: str) -> str:
    """장부에 적을 값의 이름. 표라면 그 칸의 제목을, 모델이 이름을 제대로 못 대면 질문을 쓴다."""
    column = column_name(e["text"], value)
    label = column or " ".join(said.split())[:40]
    # 이름 대신 값('총무' 대신 '유지나')이나 원문 문장을 옮겨 적었다
    copied = not column and (contains_value(label, value) or (len(label) > 15 and squash(label) in squash(e["text"])))
    about = heading(e["anchor"]) or Path(e["name"]).stem
    if len(re.findall(r"[^\W\d_]", label)) < 2 or says_unknown(label) or copied or label in about:
        label = " ".join(w.prompt.split()).rstrip("?？ ")[:40]
    return f"{about} · {label}"  # '수강료'만으로는 어느 반인지 모른다


def spot(t: Texts, e: dict[str, Any], limit: int = 300) -> str:
    """'공지.md 3줄 (토요반 안내) “…”'처럼 근거가 있는 자리와 글."""
    return f"{e['name']} {t.place(e['anchor'])} “{e['text'][:limit]}”"


def _numbered(t: Texts, lines: list[dict[str, Any]]) -> str:
    shown, title = [], ""
    for i, e in enumerate(lines, 1):
        if e["name"] != title:
            title = e["name"]
            shown.append(t.doc.format(name=title))
        shown.append(f"{i}. {e['text']}")
    return "\n".join(shown)


def honest(w: Work, answer: str, e: dict[str, Any], value: str = "") -> str:
    """모델 문장에 원문·질문에 없는 말이 있거나 정작 값이 빠졌으면 버리고 원문 문장을 그대로 말한다."""
    answer = " ".join(answer.split())
    value = value or e["text"]
    if contains_value(value, answer):  # '$120'를 '120'이라고만 말하면 값 그대로 말한다
        answer = value
    fair = answer and faithful(answer, f"{e['text']} {w.prompt} {Path(e['name']).stem}") and contains_value(answer, value) and not drops_limit(answer, e["text"])
    source = e["text"] if sentence(e["text"]) else value  # 표의 행은 문장이 아니므로 값만
    w.meta["said"] = answer if fair else source
    return str(w.meta["said"])


# ── 요약 ─────────────────────────────────────────────────────


def digest(w: Work) -> tuple[str, bool]:
    """중요한 줄을 골라 원문 그대로 늘어놓는다. 새 문장을 쓰지 않으므로 요약에 지어낸 말이 낄 수 없다."""
    docs = w.tool("sallim_docs", {"limit": 50}).get("docs") or []
    want = [k for k in key_words(w.prompt) if not _DIGEST.search(k) and not re.match(r"요약|정리|문서|내용|전체|summar|document|doc\b|please|file", k, re.I)]
    chosen = [x for x in docs if want and any(mentions(Path(x["name"]).stem, k) for k in want)]
    if not chosen and want:
        ids = [h["doc"] for h in w.tool("sallim_find", {"query": " ".join(want), "limit": 3}).get("hits") or []]
        chosen = [x for x in docs if x["doc"] in ids[:1]]
    chosen = chosen or docs
    out: list[str] = []
    each = 5 if len(chosen) == 1 else 3 if len(chosen) <= 3 else 2
    for x in chosen[:5]:
        lines = _whole(w, x)
        while len(lines) > each:  # 긴 문서는 토막마다 고르고, 고른 것끼리 다시 고른다
            parts = _split(lines)
            keep = each if len(parts) == 1 else max(1, min(each, 2 * each // len(parts) + 1))
            kept = [e for p in parts for e in _key_lines(w, p, keep)]
            if len(kept) >= len(lines):
                kept = kept[:each]
            lines = kept
        if lines:
            out.append(w.t.digest_doc.format(name=x["name"]) + "".join(f"\n- {e['text'][:300]} ({w.t.place(re.sub(r'\s*\(.+\)$', '', str(e['anchor'])))})" for e in lines))
    if not out:
        return w.t.unknown, False
    if len(chosen) > 5:
        out.append(w.t.digest_more.format(n=len(chosen), k=5))
    return "\n\n".join([w.t.digest_head, *out]), True


def _whole(w: Work, x: dict[str, Any]) -> list[dict[str, Any]]:
    """문서 하나를 끝까지 읽는다(최대 다섯 쪽). 제목 줄은 고를 거리가 아니므로 뺀다."""
    rows: list[dict[str, Any]] = []
    args: dict[str, Any] = {"doc": x["doc"], "max_chars": 6000}
    for _ in range(5):
        res = w.tool("sallim_read", args)
        for b in res.get("blocks") or []:
            text = re.sub(r"^[-*+•]\s+", "", " ".join(str(b.get("text") or "").split()))
            if re.search(r"[^\W\d_]{2}", text) and not text.startswith("#"):
                rows.append({"name": x["name"], "anchor": b["anchor"], "text": text})
        if not res.get("next_start"):
            break
        args = {**args, "start": res["next_start"]}
    return rows


def _split(lines: list[dict[str, Any]], size: int = WINDOW) -> list[list[dict[str, Any]]]:
    parts: list[list[dict[str, Any]]] = [[]]
    used = 0
    for e in lines:
        if parts[-1] and used + len(e["text"]) > size:
            parts.append([])
            used = 0
        parts[-1].append(e)
        used += len(e["text"]) + 12
    return parts


def _key_lines(w: Work, lines: list[dict[str, Any]], n: int) -> list[dict[str, Any]]:
    if len(lines) <= n:
        return lines
    shown = _numbered(w.t, [{**e, "text": e["text"][:400]} for e in lines])
    try:
        r = w.reader.ask(w.t.role, f"{shown}\n\n{w.t.digest_ask.format(n=n)}", _lines_schema(n), max_tokens=60, timeout=w.left())
        got = sorted({int(i) for i in r.get("lines") or [] if 1 <= int(i) <= len(lines)})[:n]
    except Stopped as exc:
        if exc.code in DEAD:
            raise
        got = []
    if not got:  # 모델이 고르지 못하면 날짜·금액이 적힌 줄을 앞에서부터 고른다
        w.meta["picked_by_rule"] = True
        got = sorted(sorted(range(1, len(lines) + 1), key=lambda i: (not re.search(r"\d", lines[i - 1]["text"]), i))[:n])
    return [lines[i - 1] for i in got]


# ── 마감 ─────────────────────────────────────────────────────


def close_run(ledger: Ledger, scope: RunScope, w: Work, text: str, found: bool, *, reason: str) -> tuple[str, bool]:
    """작은 모델에게 마감 양식을 맡기지 않는다. 등록된 근거가 있을 때만 '확인'으로 적는다. (보여 줄 글, 영수증이 남았는가)"""
    if seen := w.meta.get("needs_sum"):
        text = f"{text}\n{w.t.written}: {seen}"
    elif not found and (seen := w.meta.get("likely")):
        text = f"{w.t.likely}\n{seen}"
    elif not found and (n := w.closest()):
        seen = spot(w.t, n, 200)
        text = f"{text}\n{w.t.near}: {seen}"
    w.meta["seen"] = seen  # 확정하지 못하고 보여 준 문장. 다음 두뇌가 '문서에 없다'고 해도 라우터가 남긴다
    hyp = text if found else f"[미확인] {text}"
    w.tool("sallim_finish", {"hypothesis": hyp[:900], "verified_fact_ids": list(w.d.fact_ids), "status": "completed", "handoff_reason": reason, "todos": [] if found else [f"미확인: {w.prompt[:80]}"]})
    return text, strict_receipt(ledger, scope) is not None
