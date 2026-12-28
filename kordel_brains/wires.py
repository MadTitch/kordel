"""공급자별 도구 호출 규격 변환기.

한 대화는 `Wire` 하나가 끝까지 들고 간다. 기록은 언제나 뒤에 덧붙이기만 한다.
Claude·Gemini·OpenAI 추론 모델은 앞선 응답 덩어리(서명·암호화된 생각 포함)를 그대로 돌려보내야 하고,
앞 기록을 고치면 요청 자체를 거절하기 때문이다.
"""

from __future__ import annotations

import base64
import json
import re
import urllib.parse
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Callable, Sequence

from .net import NetError, Response
from .scope import ToolOutcome, ToolSpec

Delta = Callable[[str], None]


@dataclass
class ToolCall:
    id: str
    name: str
    args: dict[str, Any] | None
    error: str = ""  # 인자를 읽지 못한 까닭. 비어 있지 않으면 실행하지 않는다


@dataclass
class Turn:
    text: str = ""
    calls: list[ToolCall] = field(default_factory=list)
    stop: str = "end"  # end | tools | length | refusal | invalid
    detail: str = ""
    usage: dict[str, int] = field(default_factory=dict)


def _args(raw: Any) -> tuple[dict[str, Any] | None, str]:
    if raw is None or raw == "":
        return {}, ""
    if isinstance(raw, dict):
        return raw, ""
    try:
        val = json.loads(raw)
    except (TypeError, ValueError):
        return None, "도구 인자가 올바른 JSON이 아닙니다."
    if isinstance(val, str):  # 두 번 감싼 JSON을 내는 로컬 서버가 있다
        try:
            val = json.loads(val)
        except ValueError:
            pass
    if val is None:
        return {}, ""
    return (val, "") if isinstance(val, dict) else (None, "도구 인자는 JSON 객체여야 합니다.")


def _image_b64(path: str) -> tuple[str, str]:
    p = Path(path)
    mime = {".jpg": "image/jpeg", ".jpeg": "image/jpeg", ".webp": "image/webp"}.get(p.suffix.lower(), "image/png")
    return mime, base64.b64encode(p.read_bytes()).decode("ascii")


_THINK = re.compile(r"<think>.*?(</think>|\Z)", re.S)
_INLINE_CALL = re.compile(r"<tool_call>\s*(\{.*?\})\s*(?:</tool_call>|\Z)", re.S)


def strip_think(text: str) -> str:
    return _THINK.sub("", text or "").strip()


class Wire:
    """start(user) → request() → consume(resp) → results() 를 되풀이한다."""

    supports_images = False
    stream = True

    def __init__(self, model: str, system: str, tools: Sequence[ToolSpec], *, max_tokens: int = 4096) -> None:
        self.model = model
        self.system = system
        self.tools = list(tools)
        self.max_tokens = max_tokens
        self.history: list[dict[str, Any]] = []
        self._n = 0

    def path(self) -> str:
        raise NotImplementedError

    def headers(self) -> dict[str, str]:
        return {}

    def user(self, text: str) -> None:
        self.history.append({"role": "user", "content": text})

    def body(self) -> dict[str, Any]:
        raise NotImplementedError

    def consume(self, resp: Response, on_delta: Delta) -> Turn:
        raise NotImplementedError

    def results(self, pairs: Sequence[tuple[ToolCall, ToolOutcome]], *, limit: int = 0) -> None:
        raise NotImplementedError

    def _cid(self) -> str:
        self._n += 1
        return f"call_{self._n}"


# ── OpenAI Chat Completions (llama-server · mlx_lm.server · Ollama /v1 · OpenRouter) ─────────


class OpenAIChatWire(Wire):
    def __init__(self, *a: Any, token_field: str = "max_tokens", temperature: float | None = 0.0, extra: dict[str, Any] | None = None, stream: bool = True, echo_reasoning: bool = False, **k: Any) -> None:
        super().__init__(*a, **k)
        self.stream = stream
        self.echo_reasoning = echo_reasoning  # OpenRouter: 추론 기록을 고치지 않고 되돌려 보내야 도구 왕복이 이어진다
        self.token_field = token_field
        self.temperature = temperature
        self.extra = dict(extra or {})
        self.history = [{"role": "system", "content": self.system}]

    def path(self) -> str:
        return "/chat/completions"

    def body(self) -> dict[str, Any]:
        b: dict[str, Any] = {"model": self.model, "messages": self.history, "stream": self.stream, self.token_field: self.max_tokens}
        if self.tools:
            b["tools"] = [{"type": "function", "function": {"name": t.name, "description": t.description, "parameters": t.schema}} for t in self.tools]
        if self.temperature is not None:
            b["temperature"] = self.temperature
        if self.stream:
            b["stream_options"] = {"include_usage": True}
        b.update(self.extra)
        return b

    def consume(self, resp: Response, on_delta: Delta) -> Turn:
        text, finish, usage = "", "", {}
        slots: dict[int, dict[str, str]] = {}
        thoughts: list[dict[str, Any]] = []
        if resp.is_stream:
            shown = _ThinkFilter(on_delta)
            for _, ev in resp.events():
                if isinstance(ev, dict) and ev.get("error"):
                    raise NetError("unavailable", str((ev["error"] or {}).get("message") if isinstance(ev["error"], dict) else ev["error"])[:300])
                usage = ev.get("usage") or usage
                for ch in ev.get("choices") or []:
                    d = ch.get("delta") or {}
                    for t in d.get("reasoning_details") or []:
                        _join_thought(thoughts, t)
                    if d.get("content"):
                        text += d["content"]
                        shown.feed(d["content"])
                    for tc in d.get("tool_calls") or []:
                        i = int(tc.get("index", len(slots)))
                        s = slots.setdefault(i, {"id": "", "name": "", "arguments": ""})
                        fn = tc.get("function") or {}
                        s["id"] = tc.get("id") or s["id"]
                        s["name"] = fn.get("name") or s["name"]
                        a = fn.get("arguments")
                        s["arguments"] += a if isinstance(a, str) else json.dumps(a, ensure_ascii=False) if a else ""
                    finish = ch.get("finish_reason") or finish
            raw_calls = [slots[i] for i in sorted(slots)]
        else:
            obj = resp.json()
            usage = obj.get("usage") or {}
            ch = (obj.get("choices") or [{}])[0]
            bad = obj.get("error") or ch.get("error")
            if bad:  # OpenRouter는 뒤쪽 공급자의 오류를 200 응답 안에 담아 보내기도 한다
                raise NetError("unavailable", str(bad.get("message") if isinstance(bad, dict) else bad)[:300])
            msg = ch.get("message") or {}
            thoughts = msg.get("reasoning_details") or []
            text = msg.get("content") or ""
            finish = ch.get("finish_reason") or ""
            raw_calls = [{"id": tc.get("id") or "", "name": (tc.get("function") or {}).get("name") or "", "arguments": (tc.get("function") or {}).get("arguments")} for tc in msg.get("tool_calls") or []]
            on_delta(strip_think(text))

        clean = strip_think(text)
        if not raw_calls and "<tool_call>" in clean:
            # 서버가 도구 호출을 해석하지 못하고 글로 흘린 경우(템플릿이 맞지 않는 소형 모델에서 잦다)
            for m in _INLINE_CALL.finditer(clean):
                try:
                    j = json.loads(m.group(1))
                    raw_calls.append({"id": "", "name": str(j.get("name") or ""), "arguments": j.get("arguments") or j.get("parameters") or {}})
                except ValueError:
                    continue
            clean = _INLINE_CALL.sub("", clean).strip()

        calls = []
        for rc in raw_calls:
            a, err = _args(rc["arguments"])
            if finish == "length" and err:
                err = "답이 길이 제한에 걸려 도구 인자가 잘렸습니다. 더 짧게 부르세요."
            calls.append(ToolCall(rc["id"] or self._cid(), rc["name"], a, err))
        msg_out: dict[str, Any] = {"role": "assistant", "content": clean}
        if calls:
            msg_out["tool_calls"] = [
                {"id": c.id, "type": "function", "function": {"name": c.name, "arguments": json.dumps(c.args or {}, ensure_ascii=False)}} for c in calls
            ]
        if self.echo_reasoning and thoughts:
            msg_out["reasoning_details"] = thoughts
        self.history.append(msg_out)
        stop = "tools" if calls else {"length": "length", "content_filter": "refusal"}.get(finish, "end")
        return Turn(clean, calls, stop, usage={"in": int(usage.get("prompt_tokens") or 0), "out": int(usage.get("completion_tokens") or 0)})

    def results(self, pairs: Sequence[tuple[ToolCall, ToolOutcome]], *, limit: int = 0) -> None:
        for c, o in pairs:
            self.history.append({"role": "tool", "tool_call_id": c.id, "content": o.as_text(limit)})


def _join_thought(parts: list[dict[str, Any]], new: dict[str, Any]) -> None:
    """나뉘어 온 추론 조각을 온 순서대로 잇는다."""
    last = parts[-1] if parts else None
    if last is None or (last.get("type"), last.get("index")) != (new.get("type"), new.get("index")):
        parts.append(dict(new))
        return
    for k, v in new.items():
        if k in ("text", "summary", "data") and isinstance(v, str):
            last[k] = (last.get(k) or "") + v
        elif v is not None:
            last[k] = v


class _ThinkFilter:
    """스트리밍 중 <think>…</think>를 화면에 흘리지 않는다."""

    def __init__(self, sink: Delta) -> None:
        self.sink, self.buf, self.inside = sink, "", False

    def feed(self, piece: str) -> None:
        self.buf += piece
        while self.buf:
            tag = "</think>" if self.inside else "<think>"
            i = self.buf.find(tag)
            if i >= 0:
                if not self.inside and i:
                    self.sink(self.buf[:i])
                self.buf, self.inside = self.buf[i + len(tag) :], not self.inside
                continue
            keep = next((n for n in range(len(tag) - 1, 0, -1) if self.buf.endswith(tag[:n])), 0)
            out, self.buf = self.buf[: len(self.buf) - keep], self.buf[len(self.buf) - keep :]
            if out and not self.inside:
                self.sink(out)
            break


# ── Ollama 고유 규격: OpenAI 호환 주소에서는 문맥 길이를 정할 수 없어 기본 4K에서 조용히 잘린다 ─────


class OllamaWire(Wire):
    def __init__(self, *a: Any, num_ctx: int = 16384, **k: Any) -> None:
        super().__init__(*a, **k)
        self.num_ctx = num_ctx
        self.history = [{"role": "system", "content": self.system}]

    def path(self) -> str:
        return "/api/chat"

    def body(self) -> dict[str, Any]:
        b: dict[str, Any] = {
            "model": self.model,
            "messages": self.history,
            "stream": True,
            "options": {"num_ctx": self.num_ctx, "num_predict": self.max_tokens, "temperature": 0},
            "keep_alive": "10m",
        }
        if self.tools:
            b["tools"] = [{"type": "function", "function": {"name": t.name, "description": t.description, "parameters": t.schema}} for t in self.tools]
        return b

    def consume(self, resp: Response, on_delta: Delta) -> Turn:
        text, calls_raw, last = "", [], {}
        shown = _ThinkFilter(on_delta)
        for ev in ([e for _, e in resp.events()] if resp.is_stream else [resp.json()]):
            if ev.get("error"):
                raise NetError("unavailable", str(ev["error"])[:300])
            m = ev.get("message") or {}
            if m.get("content"):
                text += m["content"]
                shown.feed(m["content"])
            calls_raw += m.get("tool_calls") or []
            last = ev
        clean = strip_think(text)
        calls = []
        for tc in calls_raw:
            fn = tc.get("function") or {}
            a, err = _args(fn.get("arguments"))
            calls.append(ToolCall(tc.get("id") or self._cid(), fn.get("name") or "", a, err))
        msg: dict[str, Any] = {"role": "assistant", "content": clean}
        if calls:
            msg["tool_calls"] = [{"function": {"name": c.name, "arguments": c.args or {}}} for c in calls]
        self.history.append(msg)
        stop = "tools" if calls else ("length" if last.get("done_reason") == "length" else "end")
        return Turn(clean, calls, stop, usage={"in": int(last.get("prompt_eval_count") or 0), "out": int(last.get("eval_count") or 0)})

    def results(self, pairs: Sequence[tuple[ToolCall, ToolOutcome]], *, limit: int = 0) -> None:
        for c, o in pairs:
            self.history.append({"role": "tool", "tool_name": c.name, "content": o.as_text(limit)})


# ── OpenAI Responses ─────────────────────────────────────────


class OpenAIResponsesWire(Wire):
    supports_images = True

    def __init__(self, *a: Any, chatgpt_plan: bool = False, effort: str = "", **k: Any) -> None:
        super().__init__(*a, **k)
        self.plan = chatgpt_plan
        self.effort = effort

    def path(self) -> str:
        return "/responses"

    def user(self, text: str) -> None:
        self.history.append({"role": "user", "content": [{"type": "input_text", "text": text}]})

    def body(self) -> dict[str, Any]:
        fns = [{"type": "function", "name": t.name, "description": t.description, "parameters": t.schema, "strict": False} for t in self.tools]
        b: dict[str, Any] = {
            "model": self.model,
            "instructions": self.system,
            "input": self.history,
            "store": False,  # 공급자 쪽 대화 보관을 끈다
            "stream": True,
            "include": ["reasoning.encrypted_content"],
        }
        if fns:
            # ChatGPT 요금제 경로는 함수를 이름공간으로 묶어야 받고, max_output_tokens는 거절한다
            b["tools"] = [{"type": "namespace", "name": "kordel", "description": "Kordel 장부 도구", "tools": fns}] if self.plan else fns
        if not self.plan:
            b["max_output_tokens"] = self.max_tokens
        if self.effort:
            b["reasoning"] = {"effort": self.effort}
        return b

    def consume(self, resp: Response, on_delta: Delta) -> Turn:
        final: dict[str, Any] | None = None
        items: list[dict[str, Any]] = []
        if resp.is_stream:
            for name, ev in resp.events():
                kind = ev.get("type") or name
                if kind == "response.output_text.delta":
                    on_delta(ev.get("delta") or "")
                elif kind == "response.output_item.done":
                    items.append(ev.get("item") or {})
                elif kind in ("response.completed", "response.incomplete"):
                    final = ev.get("response") or {}
                elif kind in ("response.failed", "error"):
                    err = (ev.get("response") or {}).get("error") or ev.get("error") or ev
                    code = str(err.get("code") or "")
                    kind2 = "quota" if "usage_limit" in code or "quota" in code else "rate" if "rate_limit" in code else "unavailable"
                    raise NetError(kind2, str(err.get("message") or code or "응답 실패")[:300], code=code)
            if final is None:
                raise NetError("network", "마침 표시 없이 답이 끊겼습니다.")
        else:
            final = resp.json()
        items = final.get("output") or items
        text, calls = "", []
        for it in items:
            if it.get("type") == "message":
                for part in it.get("content") or []:
                    if part.get("type") == "output_text":
                        text += part.get("text") or ""
                    elif part.get("type") == "refusal":
                        return Turn(part.get("refusal") or "", [], "refusal")
            elif it.get("type") == "function_call":
                a, err = _args(it.get("arguments"))
                calls.append(ToolCall(it.get("call_id") or it.get("id") or self._cid(), it.get("name") or "", a, err))
        if not resp.is_stream:
            on_delta(text)
        self.history += items
        why = (final.get("incomplete_details") or {}).get("reason") or ""
        if final.get("status") == "incomplete":
            stop = "refusal" if why == "content_filter" else "length"
            calls = []
        else:
            stop = "tools" if calls else "end"
        u = final.get("usage") or {}
        return Turn(text, calls, stop, why, {"in": int(u.get("input_tokens") or 0), "out": int(u.get("output_tokens") or 0)})

    def results(self, pairs: Sequence[tuple[ToolCall, ToolOutcome]], *, limit: int = 0) -> None:
        for c, o in pairs:
            out: Any = o.as_text(limit)
            if o.images:
                out = [{"type": "input_text", "text": out}]
                for p in o.images:
                    mime, data = _image_b64(p)
                    out.append({"type": "input_image", "image_url": f"data:{mime};base64,{data}"})
            self.history.append({"type": "function_call_output", "call_id": c.id, "output": out})


# ── Anthropic Messages ───────────────────────────────────────


class AnthropicWire(Wire):
    supports_images = True
    VERSION = "2026-10-21"
    FALLBACK_BETA = "server-side-fallback-2026-07-01"
    FALLBACK_MODELS = ("claude-opus-5", "claude-sonnet-5-5", "claude-sonnet-5-6", "claude-fable-5-1", "claude-fable-5-2")

    def __init__(self, *a: Any, effort: str = "medium", **k: Any) -> None:
        k.setdefault("max_tokens", 16000)
        super().__init__(*a, **k)
        self.effort = effort
        self.fallback = self.model.startswith(self.FALLBACK_MODELS)

    def path(self) -> str:
        return "/v1/messages"

    def headers(self) -> dict[str, str]:
        h = {"anthropic-version": self.VERSION}
        if self.fallback:
            h["anthropic-beta"] = self.FALLBACK_BETA
        return h

    def body(self) -> dict[str, Any]:
        # temperature·thinking 설정은 보내지 않는다: 현행 모델과 이 API 판이 400으로 거절한다
        b: dict[str, Any] = {
            "model": self.model,
            "max_tokens": self.max_tokens,
            "system": self.system,
            "messages": self.history,
            "stream": True,
            "cache_control": {"type": "ephemeral"},
        }
        if self.effort:
            b["output_config"] = {"effort": self.effort}
        if self.tools:
            b["tools"] = [{"name": t.name, "description": t.description, "input_schema": t.schema} for t in self.tools]
        if self.fallback:
            b["fallbacks"] = "default"
        return b

    def consume(self, resp: Response, on_delta: Delta) -> Turn:
        blocks: list[dict[str, Any]] = []
        partial: dict[int, str] = {}
        stop, details, usage, done = "", {}, {}, False
        if resp.is_stream:
            for name, ev in resp.events():
                kind = ev.get("type") or name
                if kind == "message_start":
                    usage.update((ev.get("message") or {}).get("usage") or {})
                elif kind == "content_block_start":
                    i = int(ev["index"])
                    while len(blocks) <= i:
                        blocks.append({})
                    blocks[i] = dict(ev.get("content_block") or {})
                elif kind == "content_block_delta":
                    b, d = blocks[int(ev["index"])], ev.get("delta") or {}
                    t = d.get("type")
                    if t == "text_delta":
                        b["text"] = b.get("text", "") + d.get("text", "")
                        on_delta(d.get("text", ""))
                    elif t == "input_json_delta":
                        partial[int(ev["index"])] = partial.get(int(ev["index"]), "") + d.get("partial_json", "")
                    elif t == "thinking_delta":
                        b["thinking"] = b.get("thinking", "") + d.get("thinking", "")
                    elif t == "signature_delta":
                        b["signature"] = b.get("signature", "") + d.get("signature", "")
                    elif t == "citations_delta":
                        b.setdefault("citations", []).append(d.get("citation"))
                elif kind == "message_delta":
                    d = ev.get("delta") or {}
                    stop, details = d.get("stop_reason") or stop, d.get("stop_details") or details
                    usage.update({k: v for k, v in (ev.get("usage") or {}).items() if v is not None})
                elif kind == "message_stop":
                    done = True
                elif kind == "error":
                    err = ev.get("error") or {}
                    raise NetError("unavailable" if err.get("type") in ("overloaded_error", "api_error", "timeout_error") else "rate" if err.get("type") == "rate_limit_error" else "bad_request", str(err.get("message") or "")[:300], code=str(err.get("type") or ""))
            if not done:
                raise NetError("network", "마침 표시 없이 답이 끊겼습니다.")
        else:
            obj = resp.json()
            blocks, stop, details, usage = obj.get("content") or [], obj.get("stop_reason") or "", obj.get("stop_details") or {}, obj.get("usage") or {}

        calls, text = [], ""
        for i, b in enumerate(blocks):
            if b.get("type") == "tool_use":
                raw = partial.get(i)
                a, err = _args(raw) if raw is not None else _args(b.get("input"))
                b["input"] = a or {}
                calls.append(ToolCall(b.get("id") or "", b.get("name") or "", a, err))
            elif b.get("type") == "text":
                text += b.get("text") or ""
        if not resp.is_stream and text:
            on_delta(text)
        use = {"in": int(usage.get("input_tokens") or 0) + int(usage.get("cache_read_input_tokens") or 0) + int(usage.get("cache_creation_input_tokens") or 0), "out": int(usage.get("output_tokens") or 0)}
        if stop == "refusal":
            return Turn(text, [], "refusal", str((details or {}).get("category") or ""), use)
        if stop == "schema_enforcement_failed":
            return Turn("", [], "invalid", stop, use)  # 문서 지침: 이 답은 버리고 도구도 부르지 않는다
        self.history.append({"role": "assistant", "content": blocks})
        if stop == "tool_use":
            return Turn(text, calls, "tools", usage=use)
        if stop == "max_tokens" and calls:
            # 잘린 도구 호출은 실행하지 않되, 짝이 되는 결과는 보내야 다음 요청이 받아들여진다
            for c in calls:
                c.error = c.error or "답이 길이 제한에 걸려 도구 호출이 끝나지 않았습니다. 더 짧게 다시 부르세요."
            return Turn(text, calls, "tools", "max_tokens", use)
        return Turn(text, [], {"max_tokens": "length", "pause_turn": "pause"}.get(stop, "end"), usage=use)

    def results(self, pairs: Sequence[tuple[ToolCall, ToolOutcome]], *, limit: int = 0) -> None:
        content = []
        for c, o in pairs:
            body: Any = o.as_text(limit)
            if o.images:
                body = [{"type": "text", "text": body}]
                for p in o.images:
                    mime, data = _image_b64(p)
                    body.append({"type": "image", "source": {"type": "base64", "media_type": mime, "data": data}})
            r: dict[str, Any] = {"type": "tool_result", "tool_use_id": c.id, "content": body}
            if not o.ok:
                r["is_error"] = True
            content.append(r)
        self.history.append({"role": "user", "content": content})


# ── Gemini generateContent ───────────────────────────────────


class GeminiWire(Wire):
    supports_images = True

    def path(self) -> str:
        return f"/v1/models/{urllib.parse.quote(self.model, safe='')}:streamGenerateContent?alt=sse"

    def user(self, text: str) -> None:
        self.history.append({"role": "user", "parts": [{"text": text}]})

    def body(self) -> dict[str, Any]:
        b: dict[str, Any] = {
            "systemInstruction": {"parts": [{"text": self.system}]},
            "contents": self.history,
            "generationConfig": {"maxOutputTokens": self.max_tokens},
        }
        if self.tools:
            b["tools"] = [{"functionDeclarations": [{"name": t.name, "description": t.description, "parametersJsonSchema": t.schema} for t in self.tools]}]
            b["toolConfig"] = {"functionCallingConfig": {"mode": "AUTO"}}
        return b

    def consume(self, resp: Response, on_delta: Delta) -> Turn:
        parts: list[dict[str, Any]] = []
        finish, usage, block = "", {}, ""
        for ev in ((e for _, e in resp.events()) if resp.is_stream else [resp.json()]):
            block = (ev.get("promptFeedback") or {}).get("blockReason") or block
            usage = ev.get("usageMetadata") or usage
            for cand in (ev.get("candidates") or [])[:1]:
                finish = cand.get("finishReason") or finish
                for p in (cand.get("content") or {}).get("parts") or []:
                    parts.append(p)  # thoughtSignature까지 받은 그대로 보관한다
                    if p.get("text") and not p.get("thought"):
                        on_delta(p["text"])
        use = {"in": int(usage.get("promptTokenCount") or 0), "out": int(usage.get("candidatesTokenCount") or 0) + int(usage.get("thoughtsTokenCount") or 0)}
        if block or finish in ("SAFETY", "PROHIBITED_CONTENT", "BLOCKLIST", "RECITATION", "SPII"):
            return Turn("", [], "refusal", block or finish, use)
        if finish in ("MALFORMED_FUNCTION_CALL", "UNEXPECTED_TOOL_CALL"):
            return Turn("", [], "invalid", finish, use)
        if not finish:
            raise NetError("network", "마침 표시 없이 답이 끊겼습니다.")
        if parts:
            self.history.append({"role": "model", "parts": parts})
        text = "".join(p.get("text") or "" for p in parts if not p.get("thought"))
        calls = []
        for p in parts:
            fc = p.get("functionCall")
            if fc:
                a, err = _args(fc.get("args"))
                calls.append(ToolCall(fc.get("id") or "", fc.get("name") or "", a, err))
        return Turn(text, calls, "tools" if calls else "length" if finish == "MAX_TOKENS" else "end", usage=use)

    def results(self, pairs: Sequence[tuple[ToolCall, ToolOutcome]], *, limit: int = 0) -> None:
        parts = []
        for c, o in pairs:
            payload = o.payload if not limit or len(o.as_text()) <= limit else {"result": o.as_text(limit)}
            fr: dict[str, Any] = {"name": c.name, "response": payload}
            if c.id:
                fr["id"] = c.id
            if o.images:
                fr["parts"] = []
                for p in o.images:
                    mime, data = _image_b64(p)
                    fr["parts"].append({"inlineData": {"mimeType": mime, "data": data}})
            parts.append({"functionResponse": fr})
        self.history.append({"role": "user", "parts": parts})
