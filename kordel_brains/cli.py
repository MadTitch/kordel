"""Tier 4: 이미 설치하고 로그인해 둔 claude / codex 구독 CLI.

실행과 출력 해석은 기존 `sallim_os.brain` 어댑터를 그대로 쓴다. 여기서 더하는 것은 세 가지다.
  - Finder에서 켠 앱은 PATH가 짧으므로 설치되는 자리를 직접 찾는다.
  - 건 하나에 묶인 MCP 서버(mcp_stdio)로만 장부를 보게 한다. 그 장치가 없으면 돌리지 않는다.
  - 이번 실행이 남긴 마감 영수증만 인정한다.
"""

from __future__ import annotations

import os
import shutil
import stat
import time
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Callable

from sallim_os import brain, mcp_server
from sallim_os.ledger import Ledger

from .loop import _PrivacyWatch as PrivacyWatch
from .net import CancelToken, Killer
from .prompting import opening
from .result import BrainRunResult
from .scope import Clearance, RunAborted, RunScope, ScopedDispatcher, leave_handoff, strict_receipt

TITLES = {
    "claude": "Claude 구독",
    "codex": "ChatGPT / GPT 구독",
    "gemini": "Gemini 구독",
    "grok": "Grok 구독",
}
_DIRS = ("~/.local/bin", "~/.claude/local", "/opt/homebrew/bin", "/usr/local/bin", "~/.npm-global/bin", "~/.bun/bin", "~/.volta/bin", "~/Library/pnpm")


def find_cli(name: str, *, home: Path | None = None, path: str | None = None) -> Path | None:
    """설치된 CLI를 찾는다. 실행해 보지는 않는다(켜는 것만으로 수백 ms가 든다)."""
    home = home or Path.home()
    first = shutil.which(name, path=path)
    spots = ([Path(first)] if first else []) + [Path(d.replace("~", str(home), 1)) / name for d in _DIRS]
    spots += sorted((home / ".nvm/versions/node").glob(f"*/bin/{name}"), reverse=True)
    for p in spots:
        try:
            st = p.stat()
        except OSError:
            continue
        # 다른 사용자가 바꿔 놓을 수 있는 파일은 쓰지 않는다
        if stat.S_ISREG(st.st_mode) and os.access(p, os.X_OK) and st.st_uid in (0, os.getuid()) and not st.st_mode & stat.S_IWOTH:
            return p
    return None


@dataclass
class SubscriptionCli:
    which: str  # claude | codex | gemini | grok
    path: Path
    adapter: Any = None  # 시험에서만 바꾼다

    @property
    def name(self) -> str:
        return f"{self.which}_subscription"

    @property
    def model_label(self) -> str:
        return TITLES[self.which]

    def _make_adapter(self) -> Any:
        if self.adapter is not None:
            return self.adapter
        mapping = {
            "claude": brain.ClaudeSubscriptionAdapter,
            "codex": brain.CodexSubscriptionAdapter,
            "gemini": brain.GeminiSubscriptionAdapter,
            "grok": brain.GrokSubscriptionAdapter,
        }
        cls = mapping.get(self.which)
        if cls is None:
            raise ValueError(f"unsupported subscription CLI: {self.which}")
        return cls()

    def run_matter(self, ledger: Ledger, matter_id: str, prompt: str, *, run: dict[str, Any], timeout: float | None = None, on_event: Callable[[dict[str, Any]], None] | None = None, cancel: CancelToken | None = None) -> BrainRunResult:
        t0 = time.perf_counter()
        scope = RunScope(matter_id, run["id"], run["start_seq"], self.name, self.model_label, Clearance.REMOTE)

        def out(outcome: str, *, text: str = "", error: str = "", code: str = "", relay: bool = False, calls: Any = ()) -> BrainRunResult:
            ok = outcome in ("completed", "waiting_owner")
            return BrainRunResult(ok=ok, adapter=self.name, model_label=self.model_label, output_text=text, elapsed_ms=int((time.perf_counter() - t0) * 1000), quota_or_auth_issue=relay, error=error, raw_meta={"code": code}, run_id=run["id"], finish_receipt=ok, outcome=outcome, tool_calls=list(calls))

        try:
            d = ScopedDispatcher(ledger, scope)  # 비밀·잠긴 건이면 CLI를 켜기 전에 끝난다
            first = opening(d, prompt)
        except RunAborted as exc:
            return out("blocked", error=exc.message, code=exc.code)
        lockdown_flag = {
            "codex": "CODEX_LOCKED_DOWN",
            "gemini": "GEMINI_LOCKED_DOWN",
            "grok": "GROK_LOCKED_DOWN",
        }.get(self.which)
        if not getattr(mcp_server, "SCOPED_SERVE", False) or (lockdown_flag and not getattr(brain, lockdown_flag, False)):
            return out("blocked", error="비밀 서랍을 가려 주는 장치가 없는 판이라 구독 CLI를 켜지 않았습니다.", code="CLI_NOT_SCOPED", relay=True)
        setattr(brain, f"{self.which.upper()}_CLI", self.path)
        adapter = self._make_adapter()
        cancel = cancel or CancelToken()
        cancel.attach(Killer(lambda: getattr(brain, "stop_run", lambda _: None)(run["id"])))
        watch = PrivacyWatch(d, cancel)
        watch.start()
        try:
            res = adapter.run(ledger.db_path, f"{first}\n\n마치기 전에 반드시 sallim_finish로 결론을 남기세요.", timeout=int(timeout or 90), run_id=run["id"], on_event=on_event or (lambda e: None))
        finally:
            watch.stop()
        if watch.tripped:
            return out("blocked", error="비밀 서랍으로 바뀌어 구독 CLI를 껐습니다.", code="HUSH_REMOTE_FORBIDDEN", relay=True, calls=res.tool_calls)
        got = strict_receipt(ledger, scope)
        if got is None and cancel.cancelled:
            return out("interrupted", error=cancel.reason, code="CANCELLED", calls=res.tool_calls)
        if got is not None:
            return out("waiting_owner" if got["status"] == "waiting_owner" else "completed", text=res.output_text or str(got.get("hypothesis") or ""), calls=res.tool_calls)
        why = res.error or "마감 영수증 없이 끝났습니다."
        with ledger.connect() as conn:
            mine = [r["id"] for r in conn.execute("SELECT id FROM fact WHERE matter_id = ? AND created_seq > ? AND superseded_by IS NULL", (matter_id, scope.start_seq))]
        leave_handoff(ledger, scope, hypothesis=res.output_text[:400], fact_ids=mine, reason=why)
        code = "TIMEOUT" if "timeout" in why else "QUOTA_OR_AUTH" if res.quota_or_auth_issue else "NO_RECEIPT"
        return out("interrupted", text=res.output_text, error=why[:300], code=code, relay=True, calls=res.tool_calls)
