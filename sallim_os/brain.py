"""구독제 두뇌 어댑터 & 쿼터 이어달리기 (Quota Relay, Stage 2).

종량제 API 키(ANTHROPIC_API_KEY, OPENAI_API_KEY, GEMINI_API_KEY)를 일절 요구하지 않으며,
환경변수에서도 의도적으로 제거하여 오직 이 맥에 이미 로그인된 공식 구독 CLI(claude, codex)만 사용한다.

Stage 2 핵심 수정:
  1. brain.py adapter.model_label -> res.model_label AttributeError 크래시 해결
  2. Codex 격리 CODEX_HOME/config.toml에 enabled_tools 및 각 sallim_* 도구별
     approval_mode = "approve"를 자동 생성(~/.codex/config.toml 원본 1바이트 무변경!)
  3. 거짓 마감(ok=True) 박멸: 종료 코드 0이어도 해당 brain_run에서 실제 sallim_finish 영수증
     (또는 유효한 waiting_owner 질문)이 장부에 기록되지 않았으면 interrupted로 판정하고 다음 두뇌로 인계
  4. on_event 실시간 스트리밍 콜백 지원: Claude(stream-json Popen) & Codex(--json Popen)
  5. 잠긴 건(locked=1)에서는 오프라인 어댑터·오케스트레이터 모두 즉시 차단
"""

from __future__ import annotations

import json
import os
import shutil
import subprocess
import tempfile
import threading
import time
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Callable

from .errors import DomainRefusal
from .ledger import Ledger
from .mcp_server import TOOL_DEFINITIONS
from .multi_brain import (
    CANONICAL_PROVIDERS,
    PROVIDER_LABELS,
    MultiModelRoundtable,
    SubscriptionQuotaPacer,
    TaskAffinityRouter,
    normalize_provider,
    parse_prompt_directives,
)
from .search import search_blocks

ROOT_DIR = Path(__file__).resolve().parent.parent
SALLIM_BIN = ROOT_DIR / "kordel" if (ROOT_DIR / "kordel").exists() else ROOT_DIR / "sallim"
STEWARD_PROMPT = Path(__file__).resolve().parent / "steward_prompt.md"

# Finder에서 켠 앱은 PATH가 짧다. 실제 자리는 동적 탐색 + kordel_brains.cli.find_cli가 찾아 넣는다.
def _resolve_cli(name: str) -> Path:
    hit = shutil.which(name)
    if hit:
        return Path(hit)
    for base in (Path.home() / ".local" / "bin", Path("/opt/homebrew/bin"), Path("/usr/local/bin")):
        cand = base / name
        if cand.exists():
            return cand
    return Path.home() / ".local" / "bin" / name


CLAUDE_CLI = _resolve_cli("claude")
CODEX_CLI = _resolve_cli("codex")
GEMINI_CLI = _resolve_cli("gemini")
GROK_CLI = _resolve_cli("grok")
USER_CODEX_AUTH = Path.home() / ".codex" / "auth.json"
USER_GEMINI_DIR = Path.home() / ".gemini"
USER_GROK_DIR = Path.home() / ".grok"
ALL_SALLIM_TOOLS = [t["name"] for t in TOOL_DEFINITIONS]

# Codex·Gemini·Grok CLI는 기본으로 셸/파일 읽기 도구를 줄 수 있다.
# 비밀 서랍의 원본과 장부 DB가 MCP를 거치지 않고 나가지 않도록 내장 도구를 끄고 Kordel MCP만 노출한다.
CODEX_LOCKED_DOWN = True
GEMINI_LOCKED_DOWN = True
GROK_LOCKED_DOWN = True
_CODEX_OFF = (
    "shell_tool",
    "unified_exec",
    "view_image",
    "multi_agent",
    "apps",
    "plugins",
    "hooks",
    "image_generation",
    "browser_use",
    "computer_use",
    "in_app_browser",
    "memories",
    "goals",
)
_GEMINI_EXCLUDE_TOOLS = (
    "run_shell_command",
    "write_file",
    "replace",
    "read_file",
    "read_many_files",
    "glob",
    "list_directory",
    "search_file_content",
    "web_fetch",
    "google_web_search",
)

FORBIDDEN_API_KEYS = (
    "ANTHROPIC_API_KEY",
    "OPENAI_API_KEY",
    "GEMINI_API_KEY",
    "GOOGLE_API_KEY",
    "XAI_API_KEY",
)


def _clean_subscription_env() -> dict[str, str]:
    """종량제 API 키 환경변수를 제거하여 순수 구독 로그인만 사용하도록 보장."""
    env = os.environ.copy()
    for k in FORBIDDEN_API_KEYS:
        env.pop(k, None)
    return env


_LIVE: dict[str, subprocess.Popen[str]] = {}


def _kill_at(proc: subprocess.Popen[str], seconds: float, run_id: str) -> threading.Timer:
    """아무 말 없이 멈춘 CLI도 제시간에 끝낸다."""
    for k in [k for k, p in _LIVE.items() if p.poll() is not None]:
        _LIVE.pop(k, None)
    _LIVE[run_id] = proc
    t = threading.Timer(seconds, proc.kill)
    t.daemon = True
    t.start()
    return t


def stop_run(run_id: str) -> None:
    """'멈춤' 단추나 비밀 서랍 전환이 돌고 있는 CLI를 바로 끈다."""
    proc = _LIVE.pop(run_id, None)
    if proc is not None and proc.poll() is None:
        proc.kill()


def _emit(on_event: Callable[[dict[str, Any]], None] | None, payload: dict[str, Any]) -> None:
    if on_event is None:
        return
    try:
        on_event(payload)
    except Exception:
        pass


@dataclass
class BrainRunResult:
    ok: bool
    adapter: str
    model_label: str
    output_text: str
    elapsed_ms: int
    quota_or_auth_issue: bool = False
    error: str = ""
    raw_meta: dict[str, Any] | None = None
    run_id: str = ""
    finish_receipt: bool = False
    outcome: str = "completed"  # completed | waiting_owner | interrupted | blocked | degraded_offline | failed
    completed_by_model: bool = True
    tool_calls: list[dict[str, Any]] = field(default_factory=list)


def _build_codex_config_toml(db_path: Path, *, run_id: str = "", allowed_tools: list[str] | None = None) -> str:
    """임시 격리 CODEX_HOME 전용 config.toml 생성 (~/.codex/config.toml 무변경).

    approval_policy="never"를 유지하면서 오직 Kordel/sallim MCP 도구들에 대해서만 approval_mode="approve"를 명시해
    Codex가 승인 정책에 막혀 빈손 종료되는 버그를 차단한다. 셸·이미지 도구는 끄고, 파일은 실행에 꼭 필요한 것만 읽게 한다.
    """
    tools = list(allowed_tools or [t["name"] for t in TOOL_DEFINITIONS])
    bin_path = ROOT_DIR / "kordel" if (ROOT_DIR / "kordel").exists() else SALLIM_BIN
    lines = [
        'approval_policy = "never"',
        'web_search = "disabled"',
        'default_permissions = "kordel"',
        "",
        "[permissions.kordel.filesystem]",
        '":root" = "deny"',
        '":minimal" = "read"',
        '":tmpdir" = "deny"',
        '":slash_tmp" = "deny"',
        f'{json.dumps(os.path.dirname(os.path.realpath(CODEX_CLI)))} = "read"',
        "",
        "[permissions.kordel.network]",
        "enabled = false",
        "",
        "[features]",
        *(f"{name} = false" for name in _CODEX_OFF),
        "",
        "[agents]",
        "enabled = false",
        "",
        "[skills]",
        "include_instructions = false",
        "",
        "[skills.bundled]",
        "enabled = false",
        "",
        "[mcp_servers.sallim]",
        f"command = {json.dumps(str(bin_path))}",
        f'args = ["mcp-serve", "--db", {json.dumps(str(db_path.resolve()))}]',
        "startup_timeout_sec = 20",
        "tool_timeout_sec = 30",
        f"enabled_tools = {json.dumps(tools)}",
    ]
    if run_id:
        lines.append("")
        lines.append("[mcp_servers.sallim.env]")
        lines.append(f"SALLIM_RUN_ID = {json.dumps(run_id)}")
    lines.append("")
    for tname in tools:
        lines.append(f"[mcp_servers.sallim.tools.{tname}]")
        lines.append('approval_mode = "approve"')
    return "\n".join(lines) + "\n"


def _build_gemini_settings_json(
    db_path: Path, *, run_id: str = "", allowed_tools: list[str] | None = None
) -> dict[str, Any]:
    """임시 격리 `.gemini/settings.json` 생성 (~/.gemini 원본 무변경, Kordel ScopedDispatcher MCP만 등록)."""
    tools = list(allowed_tools or [t["name"] for t in TOOL_DEFINITIONS])
    bin_path = ROOT_DIR / "kordel" if (ROOT_DIR / "kordel").exists() else SALLIM_BIN
    server_entry: dict[str, Any] = {
        "command": str(bin_path),
        "args": ["mcp-serve", "--db", str(db_path.resolve())],
        "trust": True,
        "includeTools": tools,
    }
    if run_id:
        server_entry["env"] = {"SALLIM_RUN_ID": run_id}
    return {
        "mcpServers": {"sallim": server_entry},
        "tools": {"exclude": list(_GEMINI_EXCLUDE_TOOLS)},
        "security": {"disableYoloMode": False},
    }


def _build_grok_config_toml(
    db_path: Path, *, run_id: str = "", allowed_tools: list[str] | None = None
) -> str:
    """임시 격리 `.grok/config.toml` 생성 (~/.grok 원본 무변경, Kordel ScopedDispatcher MCP만 등록)."""
    tools = list(allowed_tools or [t["name"] for t in TOOL_DEFINITIONS])
    bin_path = ROOT_DIR / "kordel" if (ROOT_DIR / "kordel").exists() else SALLIM_BIN
    lines = [
        'approval_policy = "never"',
        "allow_shell = false",
        "allow_filesystem = false",
        "",
        "[mcp_servers.sallim]",
        f"command = {json.dumps(str(bin_path))}",
        f'args = ["mcp-serve", "--db", {json.dumps(str(db_path.resolve()))}]',
        "startup_timeout_sec = 20",
        "tool_timeout_sec = 30",
        f"enabled_tools = {json.dumps(tools)}",
    ]
    if run_id:
        lines.append("")
        lines.append("[mcp_servers.sallim.env]")
        lines.append(f"SALLIM_RUN_ID = {json.dumps(run_id)}")
    return "\n".join(lines) + "\n"


class ClaudeSubscriptionAdapter:
    """로그인된 Claude 구독 CLI에 sallim MCP 22-시스템콜만 물려 실시간 스트리밍 실행."""

    name = "claude_subscription"
    model_label = "claude-sub"

    def run(
        self,
        db_path: Path,
        prompt: str,
        *,
        timeout: int = 90,
        run_id: str = "",
        on_event: Callable[[dict[str, Any]], None] | None = None,
    ) -> BrainRunResult:
        t0 = time.perf_counter()
        if not CLAUDE_CLI.exists():
            return BrainRunResult(
                ok=False,
                adapter=self.name,
                model_label=self.model_label,
                output_text="",
                elapsed_ms=0,
                quota_or_auth_issue=True,
                error=f"claude CLI not found at {CLAUDE_CLI}",
                run_id=run_id,
                outcome="failed",
            )

        with tempfile.TemporaryDirectory(prefix="sallim-claude-") as tmpdir:
            tmp = Path(tmpdir)
            bin_path = ROOT_DIR / "kordel" if (ROOT_DIR / "kordel").exists() else SALLIM_BIN
            server_entry: dict[str, Any] = {
                "command": str(bin_path),
                "args": ["mcp-serve", "--db", str(db_path.resolve())],
            }
            if run_id:
                server_entry["env"] = {"SALLIM_RUN_ID": run_id}
            mcp_cfg = {"mcpServers": {"sallim": server_entry}}
            mcp_path = tmp / "sallim_mcp.json"
            mcp_path.write_text(json.dumps(mcp_cfg, ensure_ascii=False, indent=2), encoding="utf-8")

            use_stream = on_event is not None
            cmd = [
                str(CLAUDE_CLI),
                "-p",
                "--tools",
                "",
                "--strict-mcp-config",
                "--mcp-config",
                str(mcp_path),
                "--system-prompt-file",
                str(STEWARD_PROMPT),
                "--no-session-persistence",
                "--permission-mode",
                "bypassPermissions",
                "--output-format",
                "stream-json" if use_stream else "json",
            ]
            if use_stream:
                cmd.extend(["--verbose", "--include-partial-messages"])
            cmd.append(prompt)

            tool_calls: list[dict[str, Any]] = []
            text_chunks: list[str] = []
            final_result_obj: dict[str, Any] | None = None
            raw_lines: list[str] = []

            try:
                proc = subprocess.Popen(
                    cmd,
                    cwd=str(tmp),
                    env=_clean_subscription_env(),
                    stdin=subprocess.DEVNULL,
                    stdout=subprocess.PIPE,
                    stderr=subprocess.PIPE,
                    text=True,
                )
                assert proc.stdout and proc.stderr
                deadline = time.monotonic() + timeout
                watchdog = _kill_at(proc, timeout, run_id)

                if use_stream:
                    for raw_line in proc.stdout:
                        if time.monotonic() > deadline:
                            proc.kill()
                            raise subprocess.TimeoutExpired(cmd, timeout)
                        line = raw_line.strip()
                        if not line:
                            continue
                        raw_lines.append(line)
                        try:
                            ev = json.loads(line)
                        except json.JSONDecodeError:
                            continue
                        if not isinstance(ev, dict):
                            continue
                        ev_type = ev.get("type", "")
                        if ev_type == "stream_event":
                            inner = ev.get("event") or {}
                            if inner.get("type") == "content_block_delta":
                                delta = inner.get("delta") or {}
                                if delta.get("type") == "text_delta" and delta.get("text"):
                                    txt = str(delta["text"])
                                    text_chunks.append(txt)
                                    _emit(on_event, {"type": "assistant_delta", "adapter": self.model_label, "text": txt})
                        elif ev_type == "assistant":
                            msg = ev.get("message") or {}
                            for blk in msg.get("content") or []:
                                if isinstance(blk, dict) and blk.get("type") == "tool_use":
                                    trec = {"tool": blk.get("name", ""), "input": blk.get("input", {})}
                                    tool_calls.append(trec)
                                    _emit(on_event, {"type": "tool_call", "adapter": self.model_label, "tool": trec["tool"]})
                        elif ev_type == "user":
                            msg = ev.get("message") or {}
                            for blk in msg.get("content") or []:
                                if isinstance(blk, dict) and blk.get("type") == "tool_result":
                                    _emit(
                                        on_event,
                                        {
                                            "type": "tool_result",
                                            "adapter": self.model_label,
                                            "is_error": bool(blk.get("is_error")),
                                        },
                                    )
                        elif ev_type == "result":
                            final_result_obj = ev
                    if time.monotonic() > deadline:
                        raise subprocess.TimeoutExpired(cmd, timeout)
                    rem = max(1.0, deadline - time.monotonic())
                    stderr_txt = proc.stderr.read()
                    proc.wait(timeout=rem)
                    stdout_txt = "\n".join(raw_lines)
                else:
                    stdout_txt, stderr_txt = proc.communicate(timeout=timeout)
                    stdout_txt = stdout_txt.strip()
                    stderr_txt = stderr_txt.strip()
                    try:
                        parsed = json.loads(stdout_txt)
                        if isinstance(parsed, dict):
                            final_result_obj = parsed
                    except json.JSONDecodeError:
                        pass
            except subprocess.TimeoutExpired:
                try:
                    proc.kill()
                    proc.wait(timeout=3)
                except Exception:
                    pass
                watchdog.cancel()
                return BrainRunResult(
                    ok=False,
                    adapter=self.name,
                    model_label=self.model_label,
                    output_text="".join(text_chunks),
                    elapsed_ms=int((time.perf_counter() - t0) * 1000),
                    quota_or_auth_issue=True,
                    error=f"claude CLI timeout ({timeout}s)",
                    run_id=run_id,
                    outcome="interrupted",
                    tool_calls=tool_calls,
                )

            watchdog.cancel()
            elapsed = int((time.perf_counter() - t0) * 1000)
            out_text = (
                str(final_result_obj.get("result") or "")
                if isinstance(final_result_obj, dict) and final_result_obj.get("result")
                else ("".join(text_chunks) or stdout_txt)
            )
            meta = (
                {k: final_result_obj.get(k) for k in ("type", "subtype", "is_error", "num_turns", "duration_ms")}
                if isinstance(final_result_obj, dict)
                else {}
            )

            lower_all = (out_text + "\n" + stderr_txt).lower()
            quota_hit = any(
                kw in lower_all
                for kw in ("rate limit", "quota", "usage limit", "overloaded", "credit", "not logged in", "login", "unauthorized", "auth")
            )
            is_err = bool(isinstance(final_result_obj, dict) and final_result_obj.get("is_error"))
            if proc.returncode != 0 or is_err:
                return BrainRunResult(
                    ok=False,
                    adapter=self.name,
                    model_label=self.model_label,
                    output_text=out_text,
                    elapsed_ms=elapsed,
                    quota_or_auth_issue=quota_hit or is_err,
                    error=(out_text if is_err else (stderr_txt or out_text))[:300] or f"exit={proc.returncode}",
                    raw_meta=meta,
                    run_id=run_id,
                    outcome="failed",
                    tool_calls=tool_calls,
                )

            return BrainRunResult(
                ok=True,
                adapter=self.name,
                model_label=self.model_label,
                output_text=out_text,
                elapsed_ms=elapsed,
                raw_meta=meta,
                run_id=run_id,
                tool_calls=tool_calls,
            )


class CodexSubscriptionAdapter:
    """로그인된 Codex 구독 CLI를 임시 격리 CODEX_HOME으로 실행(~/.codex/config.toml 무변경)."""

    name = "codex_subscription"
    model_label = "codex-sub"

    def run(
        self,
        db_path: Path,
        prompt: str,
        *,
        timeout: int = 90,
        run_id: str = "",
        on_event: Callable[[dict[str, Any]], None] | None = None,
    ) -> BrainRunResult:
        t0 = time.perf_counter()
        if not CODEX_CLI.exists():
            return BrainRunResult(
                ok=False,
                adapter=self.name,
                model_label=self.model_label,
                output_text="",
                elapsed_ms=0,
                quota_or_auth_issue=True,
                error=f"codex CLI not found at {CODEX_CLI}",
                run_id=run_id,
                outcome="failed",
            )

        with tempfile.TemporaryDirectory(prefix="sallim-codex-") as tmpdir:
            tmp = Path(tmpdir)
            codex_home = tmp / "codex_home"
            work_dir = tmp / "empty_cwd"
            codex_home.mkdir()
            work_dir.mkdir()

            if USER_CODEX_AUTH.exists():
                shutil.copy2(USER_CODEX_AUTH, codex_home / "auth.json")

            # 임시 CODEX_HOME 전용 config.toml에 sallim_* 도구별 approval_mode="approve" 명시!
            (codex_home / "config.toml").write_text(
                _build_codex_config_toml(db_path, run_id=run_id),
                encoding="utf-8",
            )

            env = _clean_subscription_env()
            env["CODEX_HOME"] = str(codex_home)

            steward_instructions = STEWARD_PROMPT.read_text(encoding="utf-8")
            full_prompt = f"{steward_instructions}\n\n[요청]\n{prompt}"

            out_msg_file = tmp / "last_msg.txt"
            cmd = [
                os.path.realpath(CODEX_CLI),
                "exec",
                "--ephemeral",
                "--skip-git-repo-check",
                "-C",
                str(work_dir),
                "-o",
                str(out_msg_file),
                "--json",
                full_prompt,
            ]

            tool_calls: list[dict[str, Any]] = []
            policy_blocked = False
            raw_lines: list[str] = []

            try:
                proc = subprocess.Popen(
                    cmd,
                    cwd=str(work_dir),
                    env=env,
                    stdin=subprocess.DEVNULL,
                    stdout=subprocess.PIPE,
                    stderr=subprocess.PIPE,
                    text=True,
                )
                assert proc.stdout and proc.stderr
                deadline = time.monotonic() + timeout
                watchdog = _kill_at(proc, timeout, run_id)

                for raw_line in proc.stdout:
                    if time.monotonic() > deadline:
                        proc.kill()
                        raise subprocess.TimeoutExpired(cmd, timeout)
                    line = raw_line.strip()
                    if not line:
                        continue
                    raw_lines.append(line)
                    try:
                        ev = json.loads(line)
                    except json.JSONDecodeError:
                        continue
                    if not isinstance(ev, dict):
                        continue
                    ev_type = ev.get("type", "")
                    item = ev.get("item") if isinstance(ev.get("item"), dict) else {}
                    item_type = item.get("type", "")

                    if ev_type == "item.started" and item_type == "mcp_tool_call":
                        tname = str(item.get("tool") or item.get("name") or "")
                        _emit(on_event, {"type": "tool_call", "adapter": self.model_label, "tool": tname})
                    elif ev_type == "item.completed" and item_type == "mcp_tool_call":
                        tname = str(item.get("tool") or item.get("name") or "")
                        err_obj = item.get("error")
                        err_s = str(err_obj or "")
                        if "requires approval" in err_s.lower() or "approval policy" in err_s.lower():
                            policy_blocked = True
                        status_s = str(item.get("status") or "")
                        trec = {
                            "tool": tname,
                            "status": status_s,
                            "error": err_s[:160] if err_s else "",
                        }
                        tool_calls.append(trec)
                        _emit(
                            on_event,
                            {
                                "type": "tool_result",
                                "adapter": self.model_label,
                                "tool": tname,
                                "is_error": bool(err_s or status_s == "failed"),
                            },
                        )
                    elif ev_type == "item.completed" and item_type == "agent_message":
                        txt = str(item.get("text") or "")
                        if txt:
                            _emit(on_event, {"type": "assistant_delta", "adapter": self.model_label, "text": txt})

                if time.monotonic() > deadline:
                    raise subprocess.TimeoutExpired(cmd, timeout)
                rem = max(1.0, deadline - time.monotonic())
                stderr_txt = proc.stderr.read().strip()
                proc.wait(timeout=rem)
            except subprocess.TimeoutExpired:
                try:
                    proc.kill()
                    proc.wait(timeout=3)
                except Exception:
                    pass
                watchdog.cancel()
                return BrainRunResult(
                    ok=False,
                    adapter=self.name,
                    model_label=self.model_label,
                    output_text="",
                    elapsed_ms=int((time.perf_counter() - t0) * 1000),
                    quota_or_auth_issue=True,
                    error=f"codex CLI timeout ({timeout}s)",
                    run_id=run_id,
                    outcome="interrupted",
                    tool_calls=tool_calls,
                )

            watchdog.cancel()
            elapsed = int((time.perf_counter() - t0) * 1000)
            stdout_txt = "\n".join(raw_lines)
            lower_all = (stdout_txt + "\n" + stderr_txt).lower()
            quota_hit = any(
                kw in lower_all
                for kw in ("rate limit", "quota", "usage limit", "429", "unauthorized", "refresh token", "login")
            )
            last_text = out_msg_file.read_text(encoding="utf-8").strip() if out_msg_file.exists() else ""

            if proc.returncode != 0:
                return BrainRunResult(
                    ok=False,
                    adapter=self.name,
                    model_label=self.model_label,
                    output_text=last_text or stdout_txt[-800:],
                    elapsed_ms=elapsed,
                    quota_or_auth_issue=quota_hit,
                    error=(stderr_txt or stdout_txt)[-400:] or f"exit={proc.returncode}",
                    run_id=run_id,
                    outcome="failed",
                    tool_calls=tool_calls,
                )

            if policy_blocked and not any(t.get("status") == "completed" and not t.get("error") for t in tool_calls):
                return BrainRunResult(
                    ok=False,
                    adapter=self.name,
                    model_label=self.model_label,
                    output_text=last_text,
                    elapsed_ms=elapsed,
                    quota_or_auth_issue=False,
                    error="MCP_POLICY_BLOCKED: Codex 도구 호출이 승인 정책에 막힘",
                    run_id=run_id,
                    outcome="blocked",
                    tool_calls=tool_calls,
                )

            return BrainRunResult(
                ok=True,
                adapter=self.name,
                model_label=self.model_label,
                output_text=last_text or stdout_txt[-800:],
                elapsed_ms=elapsed,
                run_id=run_id,
                tool_calls=tool_calls,
            )


class GeminiSubscriptionAdapter:
    """@google/gemini-cli 구독 어댑터 (격리 .gemini/settings.json + Kordel ScopedDispatcher MCP)."""

    name = "gemini_subscription"
    model_label = "gemini-sub"

    def run(
        self,
        db_path: Path,
        prompt: str,
        *,
        timeout: int = 90,
        run_id: str = "",
        on_event: Callable[[dict[str, Any]], None] | None = None,
    ) -> BrainRunResult:
        t0 = time.perf_counter()
        cli_path = GEMINI_CLI if GEMINI_CLI.exists() else _resolve_cli("gemini")
        if not cli_path.exists():
            return BrainRunResult(
                ok=False,
                adapter=self.name,
                model_label=self.model_label,
                output_text="",
                elapsed_ms=0,
                quota_or_auth_issue=True,
                error=f"gemini CLI not found at {cli_path}",
                run_id=run_id,
                outcome="failed",
            )

        with tempfile.TemporaryDirectory(prefix="sallim-gemini-") as tmpdir:
            tmp = Path(tmpdir)
            work_dir = tmp / "work"
            gemini_dir = work_dir / ".gemini"
            gemini_dir.mkdir(parents=True)
            settings_path = gemini_dir / "settings.json"
            settings_path.write_text(
                json.dumps(_build_gemini_settings_json(db_path, run_id=run_id), ensure_ascii=False, indent=2),
                encoding="utf-8",
            )

            steward_instructions = STEWARD_PROMPT.read_text(encoding="utf-8")
            full_prompt = f"{steward_instructions}\n\n[요청]\n{prompt}"

            cmd = [
                str(cli_path),
                "-p",
                full_prompt,
                "--output-format",
                "json",
                "--approval-mode",
                "yolo",
            ]
            env = _clean_subscription_env()
            env["GEMINI_CLI_SYSTEM_SETTINGS_PATH"] = str(settings_path)

            tool_calls: list[dict[str, Any]] = []
            try:
                proc = subprocess.Popen(
                    cmd,
                    cwd=str(work_dir),
                    env=env,
                    stdin=subprocess.DEVNULL,
                    stdout=subprocess.PIPE,
                    stderr=subprocess.PIPE,
                    text=True,
                )
                watchdog = _kill_at(proc, timeout, run_id)
                stdout_txt, stderr_txt = proc.communicate(timeout=timeout)
            except subprocess.TimeoutExpired:
                try:
                    proc.kill()
                    proc.wait(timeout=3)
                except Exception:
                    pass
                watchdog.cancel()
                return BrainRunResult(
                    ok=False,
                    adapter=self.name,
                    model_label=self.model_label,
                    output_text="",
                    elapsed_ms=int((time.perf_counter() - t0) * 1000),
                    quota_or_auth_issue=True,
                    error=f"gemini CLI timeout ({timeout}s)",
                    run_id=run_id,
                    outcome="interrupted",
                    tool_calls=tool_calls,
                )

            watchdog.cancel()
            elapsed = int((time.perf_counter() - t0) * 1000)
            stdout_txt = (stdout_txt or "").strip()
            stderr_txt = (stderr_txt or "").strip()
            parsed: dict[str, Any] | None = None
            try:
                obj = json.loads(stdout_txt)
                if isinstance(obj, dict):
                    parsed = obj
            except json.JSONDecodeError:
                pass

            out_text = ""
            if isinstance(parsed, dict):
                out_text = str(parsed.get("response") or parsed.get("result") or parsed.get("text") or "")
                for tc in parsed.get("tool_calls") or []:
                    if isinstance(tc, dict):
                        tool_calls.append(tc)
            if not out_text:
                out_text = stdout_txt
            if out_text:
                _emit(on_event, {"type": "assistant_delta", "adapter": self.model_label, "text": out_text})

            lower_all = (out_text + "\n" + stderr_txt).lower()
            quota_hit = any(
                kw in lower_all
                for kw in ("rate limit", "quota", "resource_exhausted", "429", "usage limit", "login", "unauthorized", "auth")
            )
            has_err = bool(isinstance(parsed, dict) and parsed.get("error"))
            if proc.returncode != 0 or has_err:
                err_msg = str((parsed or {}).get("error") or stderr_txt or out_text)[:300] or f"exit={proc.returncode}"
                return BrainRunResult(
                    ok=False,
                    adapter=self.name,
                    model_label=self.model_label,
                    output_text=out_text,
                    elapsed_ms=elapsed,
                    quota_or_auth_issue=quota_hit or has_err,
                    error=err_msg,
                    raw_meta=parsed,
                    run_id=run_id,
                    outcome="failed",
                    tool_calls=tool_calls,
                )

            return BrainRunResult(
                ok=True,
                adapter=self.name,
                model_label=self.model_label,
                output_text=out_text,
                elapsed_ms=elapsed,
                raw_meta=parsed,
                run_id=run_id,
                tool_calls=tool_calls,
            )


class GrokSubscriptionAdapter:
    """xAI 공식 `grok` CLI 구독 어댑터 (격리 .grok/config.toml + Kordel ScopedDispatcher MCP)."""

    name = "grok_subscription"
    model_label = "grok-sub"

    def run(
        self,
        db_path: Path,
        prompt: str,
        *,
        timeout: int = 90,
        run_id: str = "",
        on_event: Callable[[dict[str, Any]], None] | None = None,
    ) -> BrainRunResult:
        t0 = time.perf_counter()
        cli_path = GROK_CLI if GROK_CLI.exists() else _resolve_cli("grok")
        if not cli_path.exists():
            return BrainRunResult(
                ok=False,
                adapter=self.name,
                model_label=self.model_label,
                output_text="",
                elapsed_ms=0,
                quota_or_auth_issue=True,
                error=f"grok CLI not found at {cli_path}",
                run_id=run_id,
                outcome="failed",
            )

        with tempfile.TemporaryDirectory(prefix="sallim-grok-") as tmpdir:
            tmp = Path(tmpdir)
            work_dir = tmp / "work"
            grok_dir = work_dir / ".grok"
            grok_dir.mkdir(parents=True)
            cfg_path = grok_dir / "config.toml"
            cfg_path.write_text(_build_grok_config_toml(db_path, run_id=run_id), encoding="utf-8")

            steward_instructions = STEWARD_PROMPT.read_text(encoding="utf-8")
            full_prompt = f"{steward_instructions}\n\n[요청]\n{prompt}"

            cmd = [
                str(cli_path),
                "-p",
                full_prompt,
                "--format",
                "json",
            ]
            env = _clean_subscription_env()
            env["GROK_CONFIG_PATH"] = str(cfg_path)

            tool_calls: list[dict[str, Any]] = []
            try:
                proc = subprocess.Popen(
                    cmd,
                    cwd=str(work_dir),
                    env=env,
                    stdin=subprocess.DEVNULL,
                    stdout=subprocess.PIPE,
                    stderr=subprocess.PIPE,
                    text=True,
                )
                watchdog = _kill_at(proc, timeout, run_id)
                stdout_txt, stderr_txt = proc.communicate(timeout=timeout)
            except subprocess.TimeoutExpired:
                try:
                    proc.kill()
                    proc.wait(timeout=3)
                except Exception:
                    pass
                watchdog.cancel()
                return BrainRunResult(
                    ok=False,
                    adapter=self.name,
                    model_label=self.model_label,
                    output_text="",
                    elapsed_ms=int((time.perf_counter() - t0) * 1000),
                    quota_or_auth_issue=True,
                    error=f"grok CLI timeout ({timeout}s)",
                    run_id=run_id,
                    outcome="interrupted",
                    tool_calls=tool_calls,
                )

            watchdog.cancel()
            elapsed = int((time.perf_counter() - t0) * 1000)
            stdout_txt = (stdout_txt or "").strip()
            stderr_txt = (stderr_txt or "").strip()
            parsed: dict[str, Any] | None = None
            try:
                obj = json.loads(stdout_txt)
                if isinstance(obj, dict):
                    parsed = obj
            except json.JSONDecodeError:
                pass

            out_text = ""
            if isinstance(parsed, dict):
                out_text = str(parsed.get("response") or parsed.get("result") or parsed.get("text") or "")
                for tc in parsed.get("tool_calls") or []:
                    if isinstance(tc, dict):
                        tool_calls.append(tc)
            if not out_text:
                out_text = stdout_txt
            if out_text:
                _emit(on_event, {"type": "assistant_delta", "adapter": self.model_label, "text": out_text})

            lower_all = (out_text + "\n" + stderr_txt).lower()
            quota_hit = any(
                kw in lower_all
                for kw in ("rate limit", "quota", "429", "usage limit", "subscription", "credit", "login", "unauthorized", "auth")
            )
            has_err = bool(isinstance(parsed, dict) and parsed.get("error"))
            if proc.returncode != 0 or has_err:
                err_msg = str((parsed or {}).get("error") or stderr_txt or out_text)[:300] or f"exit={proc.returncode}"
                return BrainRunResult(
                    ok=False,
                    adapter=self.name,
                    model_label=self.model_label,
                    output_text=out_text,
                    elapsed_ms=elapsed,
                    quota_or_auth_issue=quota_hit or has_err,
                    error=err_msg,
                    raw_meta=parsed,
                    run_id=run_id,
                    outcome="failed",
                    tool_calls=tool_calls,
                )

            return BrainRunResult(
                ok=True,
                adapter=self.name,
                model_label=self.model_label,
                output_text=out_text,
                elapsed_ms=elapsed,
                raw_meta=parsed,
                run_id=run_id,
                tool_calls=tool_calls,
            )


ClaudeSubAdapter = ClaudeSubscriptionAdapter
CodexSubAdapter = CodexSubscriptionAdapter
GeminiSubAdapter = GeminiSubscriptionAdapter
GrokSubAdapter = GrokSubscriptionAdapter


class OfflineNoModelAdapter:
    """완전 오프라인 무모델 두뇌 (잠긴 서랍은 철저히 차단, 열린 건에서만 장부 검색·대조 수행)."""

    name = "offline_no_model"
    model_label = "offline-zero-model"

    def run(self, ledger: Ledger, matter_id: str, query: str) -> BrainRunResult:
        t0 = time.perf_counter()
        matter = ledger.get_matter(matter_id, include_locked=False)
        if matter is None:
            raise DomainRefusal("NOT_VISIBLE", "잠긴 서랍이거나 존재하지 않는 건에서는 오프라인 두뇌를 실행할 수 없습니다.")

        search_res = search_blocks(ledger, query, matter_id=matter_id, limit=5, include_locked=False)
        facts = [f for f in ledger.list_facts(matter_id, include_locked=False) if int(f.get("grade", 0)) >= 2 and not f.get("encrypted")]
        wake = ledger.load_wake(matter_id, include_locked=False)

        lines = [f"[오프라인 무모델 응답] 건={matter_id}, 검색어='{query}'"]
        if search_res["hits"]:
            lines.append(f"원문 검색 적중 {len(search_res['hits'])}건 ({search_res['elapsed_ms']}ms, match={search_res['match']}):")
            for h in search_res["hits"][:3]:
                lines.append(f"  - [{Path(h['file_path']).name} · {h['anchor']}] {h['snippet']}")
        if facts:
            lines.append(f"검증된 사실 {len(facts)}건:")
            for f in facts[:5]:
                lines.append(f"  - {f['key']} = {f['value']} (출처: {f['anchor']}, 확인: {f['checked_at']})")
        if wake:
            lines.append(f"직전 인수인계({wake['last_model']}): {wake['hypothesis']}")

        ledger.save_wake(
            matter_id,
            hypothesis=f"오프라인 무모델로 '{query}' 검색 및 검증 근거 {len(facts)}건 대조 완료",
            verified_fact_ids=[f["id"] for f in facts[:10]],
            open_proposals=wake["open_proposals"] if wake else [],
            last_model=self.model_label,
            handoff_reason="offline_fallback",
            actor="maker",
            status="degraded_offline",
        )
        return BrainRunResult(
            ok=True,
            adapter=self.name,
            model_label=self.model_label,
            output_text="\n".join(lines),
            elapsed_ms=int((time.perf_counter() - t0) * 1000),
            finish_receipt=False,
            outcome="degraded_offline",
            completed_by_model=False,
        )


class QuotaRelayOrchestrator:
    """Claude → GPT(Codex) → Gemini → Grok 4대 구독 스마트 순환·작업별 배정·합동 논의 오케스트레이터."""

    def __init__(self, ledger: Ledger) -> None:
        self.ledger = ledger
        self.claude = ClaudeSubscriptionAdapter()
        self.codex = CodexSubscriptionAdapter()
        self.gemini = GeminiSubscriptionAdapter()
        self.grok = GrokSubscriptionAdapter()
        self.offline = OfflineNoModelAdapter()
        self.pacer = SubscriptionQuotaPacer(ledger)
        self.affinity_router = TaskAffinityRouter(self.pacer)
        self.roundtable = MultiModelRoundtable(
            ledger,
            self.pacer,
            provider_invoker=self._invoke_provider_for_roundtable,
            local_invoker=self._invoke_local_for_roundtable,
        )

    def _adapter_by_provider(self, prov: str) -> ClaudeSubscriptionAdapter | CodexSubscriptionAdapter | GeminiSubscriptionAdapter | GrokSubscriptionAdapter:
        key = normalize_provider(prov)
        return {
            "claude": self.claude,
            "gpt": self.codex,
            "gemini": self.gemini,
            "grok": self.grok,
        }.get(key, self.claude)

    def _invoke_provider_for_roundtable(self, provider: str, matter_id: str, prompt: str, timeout: int) -> dict[str, Any]:
        adapter = self._adapter_by_provider(provider)
        run_rec = self.ledger.start_brain_run(matter_id, adapter.name, model_label=adapter.model_label)
        res = adapter.run(self.ledger.db_path, prompt, timeout=timeout, run_id=run_rec["id"])
        self.ledger.complete_brain_run(
            run_rec["id"],
            "completed" if res.ok else "failed",
            reason=(res.error or "roundtable_turn")[:200],
        )
        return res.__dict__

    def _invoke_local_for_roundtable(self, matter_id: str, prompt: str) -> dict[str, Any]:
        return self.offline.run(self.ledger, matter_id, prompt).__dict__

    def _run_adapter_with_receipt_check(
        self,
        adapter: ClaudeSubscriptionAdapter | CodexSubscriptionAdapter | GeminiSubscriptionAdapter | GrokSubscriptionAdapter,
        matter_id: str,
        prompt: str,
        *,
        timeout: int = 90,
        on_event: Callable[[dict[str, Any]], None] | None = None,
    ) -> BrainRunResult:
        """brain_run을 시작하고, 종료 후 실제 sallim_finish 영수증(또는 waiting_owner ask)을 엄격히 검증한다."""
        run_rec = self.ledger.start_brain_run(matter_id, adapter.name, model_label=adapter.model_label)
        run_id = run_rec["id"]
        start_seq = int(run_rec["start_seq"])

        res = adapter.run(self.ledger.db_path, prompt, timeout=timeout, run_id=run_id, on_event=on_event)
        res.run_id = run_id

        receipt = self.ledger.get_run_finish_receipt(run_id, matter_id, after_seq=start_seq)
        asked = self.ledger.has_run_ask_created(matter_id, after_seq=start_seq, run_id=run_id)

        if receipt is not None:
            w_status = str(receipt.get("status") or "completed")
            if w_status == "interrupted":
                res.ok = False
                res.finish_receipt = False
                res.completed_by_model = False
                res.outcome = "interrupted"
                res.error = res.error or "WAKE_INTERRUPTED: 모델이 interrupted 상태로 마감해 미완료 교대 대상입니다"
                self.ledger.complete_brain_run(
                    run_id, "interrupted", reason="wake_status_interrupted", finished_seq=int(receipt["event_seq"])
                )
                return res
            if w_status == "waiting_owner":
                if not asked:
                    res.ok = False
                    res.finish_receipt = False
                    res.completed_by_model = False
                    res.outcome = "interrupted"
                    res.error = res.error or "WAITING_OWNER_WITHOUT_ASK: 미답변 자기 질문 없이 waiting_owner로 마감되었습니다"
                    self.ledger.complete_brain_run(
                        run_id, "interrupted", reason="waiting_owner_without_ask", finished_seq=int(receipt["event_seq"])
                    )
                    return res
                res.finish_receipt = True
                res.completed_by_model = True
                res.outcome = "waiting_owner"
                self.ledger.complete_brain_run(
                    run_id, "waiting_owner", reason="waiting_owner_verified", finished_seq=int(receipt["event_seq"])
                )
                return res
            res.finish_receipt = True
            res.completed_by_model = True
            res.outcome = "completed"
            self.ledger.complete_brain_run(
                run_id, "completed", reason="finish_receipt_verified", finished_seq=int(receipt["event_seq"])
            )
            return res

        if res.ok and asked:
            # 모델이 주인에게 미답변 질문을 등록하고 마감 대기 상태가 된 경우
            res.finish_receipt = True
            res.completed_by_model = True
            res.outcome = "waiting_owner"
            self.ledger.complete_brain_run(run_id, "waiting_owner", reason="ask_registered")
            return res

        # 거짓 마감(ok=True) 원천 박멸! exit 0이어도 영수증 없으면 interrupted!
        if res.ok and receipt is None:
            res.ok = False
            res.finish_receipt = False
            res.completed_by_model = False
            res.outcome = "interrupted"
            res.error = res.error or "NO_FINISH_RECEIPT: 프로세스는 종료되었으나 sallim_finish 영수증이 장부에 기록되지 않음"
            self.ledger.complete_brain_run(run_id, "interrupted", reason=res.error[:200])
            return res

        # 정상 실패(타임아웃·인증·정책 차단 등)
        final_state = res.outcome if res.outcome in ("interrupted", "blocked", "failed") else "failed"
        res.finish_receipt = False
        res.completed_by_model = False
        self.ledger.complete_brain_run(run_id, final_state, reason=res.error[:200])
        return res

    def ask(
        self,
        matter_id: str,
        prompt: str,
        mode: str = "auto",
        timeout: int = 90,
        on_event: Callable[[dict[str, Any]], None] | None = None,
        *,
        preferred: str | None = None,
    ) -> dict[str, Any]:
        """구독 두뇌에 질의하고, 미완료/쿼터/오류 시 wake를 통해 보조 두뇌로 자동 이어달리기.

        stage2_contract.md 시그니처(mode, timeout, on_event)와 기존 preferred 키워드 모두 지원한다.
        """
        eff_mode = preferred or mode
        # 잠긴 건 즉시 차단 · 비밀 서랍(hush=1)은 원격 CLI로 절대 보내지 않음
        matter = self.ledger.get_matter(matter_id, include_locked=False)
        if matter is None:
            raise DomainRefusal("NOT_VISIBLE", "건을 찾을 수 없거나 잠긴 서랍입니다.")

        directives = parse_prompt_directives(prompt)
        wants_roundtable = eff_mode == "roundtable" or directives["roundtable_requested"]

        if wants_roundtable:
            _emit(on_event, {"type": "job_started", "matter_id": matter_id, "mode": "roundtable"})
            rt = self.roundtable.run(matter_id, prompt, timeout=timeout, on_event=on_event)
            lbl = "맥 내장 AI (비밀 서랍)" if rt.get("hush_protected") else " · ".join(rt.get("participant_labels") or ["합동 논의"]) + " 합동 논의"
            final_rec = BrainRunResult(
                ok=bool(rt.get("ok")),
                adapter="multi_model_roundtable",
                model_label=lbl,
                output_text=str(rt.get("consensus_text") or ""),
                elapsed_ms=0,
                finish_receipt=bool(rt.get("ok")),
                outcome="completed" if rt.get("ok") else "degraded_offline",
                completed_by_model=bool(rt.get("ok") and not rt.get("hush_protected")),
            )
            _emit(on_event, {"type": "job_completed", "matter_id": matter_id, "outcome": final_rec.outcome, "model": lbl})
            return {
                "ok": bool(rt.get("ok")),
                "outcome": final_rec.outcome,
                "completed_by_model": final_rec.completed_by_model,
                "degraded_to_offline": bool(rt.get("hush_protected")),
                "roundtable": rt,
                "chain": [final_rec.__dict__],
                "final": final_rec.__dict__,
            }

        if matter["hush"]:
            eff_mode = "offline"

        _emit(on_event, {"type": "job_started", "matter_id": matter_id, "mode": eff_mode})

        if eff_mode == "offline":
            res = self.offline.run(self.ledger, matter_id, prompt)
            _emit(on_event, {"type": "job_completed", "matter_id": matter_id, "outcome": res.outcome, "model": res.model_label})
            return {
                "ok": res.ok,
                "outcome": res.outcome,
                "completed_by_model": False,
                "degraded_to_offline": True,
                "chain": [res.__dict__],
                "final": res.__dict__,
            }

        routing = self.affinity_router.rank_providers(prompt, available=list(CANONICAL_PROVIDERS))
        cleaned_prompt = routing["cleaned_prompt"]
        pinned = routing["pinned_provider"]

        if pinned:
            ranked_keys = [r["provider"] for r in routing["ranked"]]
        elif eff_mode in ("auto", "smart"):
            ranked_keys = [r["provider"] for r in routing["ranked"]]
        else:
            norm_m = normalize_provider(eff_mode)
            if norm_m in CANONICAL_PROVIDERS:
                rest = [r["provider"] for r in routing["ranked"] if r["provider"] != norm_m]
                ranked_keys = [norm_m, *rest]
            else:
                ranked_keys = [r["provider"] for r in routing["ranked"]]

        order = [self._adapter_by_provider(k) for k in ranked_keys]
        chain: list[dict[str, Any]] = []
        for idx, adapter in enumerate(order):
            prov_key = ranked_keys[idx]
            wake = self.ledger.load_wake(matter_id, include_locked=False)
            wake_ctx = (
                f"\n[이전 인수인계표 wake v2]\n직전 두뇌: {wake['last_model']}\n가설: {wake['hypothesis']}\n"
                f"검증 사실 ID: {wake['verified_fact_ids']}\n미결 제안: {wake['open_proposals']}\n"
                if wake
                else ""
            )
            full_prompt = (
                f"대상 건 ID: {matter_id}{wake_ctx}\n"
                f"반드시 sallim MCP 도구를 사용해 근거를 확인하고, 마치기 전에 sallim_finish(matter_id='{matter_id}', last_model='{adapter.model_label}', ...)를 호출하세요.\n"
                f"요청: {cleaned_prompt}"
            )
            res = self._run_adapter_with_receipt_check(adapter, matter_id, full_prompt, timeout=timeout, on_event=on_event)
            chain.append(res.__dict__)
            if res.ok and res.finish_receipt:
                self.pacer.record_usage(prov_key)
                _emit(
                    on_event,
                    {"type": "job_completed", "matter_id": matter_id, "outcome": res.outcome, "model": res.model_label},
                )
                return {
                    "ok": True,
                    "outcome": res.outcome,
                    "completed_by_model": True,
                    "degraded_to_offline": False,
                    "routing": {**routing, "selected": prov_key, "selected_label": PROVIDER_LABELS.get(prov_key, prov_key)},
                    "pacer": self.pacer.list_states(),
                    "chain": chain,
                    "final": res.__dict__,
                }

            if res.quota_or_auth_issue:
                self.pacer.mark_rate_limited(prov_key)

            # 실패·미완료(영수증 누락) 시 res.model_label 사용(AttributeError 수정!) + system interrupted 체크포인트 기록
            next_label = order[idx + 1].model_label if idx + 1 < len(order) else self.offline.model_label
            _emit(
                on_event,
                {
                    "type": "relay_handoff",
                    "from": res.model_label,
                    "to": next_label,
                    "from_model": res.model_label,
                    "to_model": next_label,
                    "reason": res.error[:120],
                },
            )
            facts = [f for f in self.ledger.list_facts(matter_id, include_locked=False) if int(f.get("grade", 0)) >= 2]
            self.ledger.save_wake(
                matter_id,
                hypothesis=f"{res.model_label} 미완료 인계({res.outcome}): {res.error[:120]}",
                verified_fact_ids=[f["id"] for f in facts[:10]],
                open_proposals=[prompt],
                last_model=res.model_label,
                handoff_reason="quota_or_error_relay" if idx == 0 else "fallback_to_offline",
                actor="system",
                run_id=res.run_id,
                status="interrupted",
            )

        # 두 구독 두뇌 모두 완주하지 못하면 오프라인 무모델로 중단 없이 폴백(정직하게 degraded_to_offline=True 표시)
        off = self.offline.run(self.ledger, matter_id, prompt)
        chain.append(off.__dict__)
        _emit(
            on_event,
            {"type": "job_completed", "matter_id": matter_id, "outcome": "degraded_offline", "model": off.model_label},
        )
        return {
            "ok": True,
            "outcome": "degraded_offline",
            "completed_by_model": False,
            "degraded_to_offline": True,
            "chain": chain,
            "final": off.__dict__,
        }

    def run_relay_handoff(
        self,
        matter_id: str,
        stage1_prompt: str,
        stage2_prompt: str,
        *,
        timeout: int = 90,
        on_event: Callable[[dict[str, Any]], None] | None = None,
    ) -> dict[str, Any]:
        """1차 Claude 구독 조사·wake 저장 → 2차 Codex 구독 이어받기·마감 이어달리기 (거짓 마감 0건)."""
        matter = self.ledger.get_matter(matter_id, include_locked=False)
        if matter is None:
            raise DomainRefusal("NOT_VISIBLE", "건을 찾을 수 없거나 잠긴 서랍입니다.")
        if matter["hush"]:
            raise DomainRefusal("HUSH_REMOTE_FORBIDDEN", "비밀 서랍의 글은 이 맥 밖으로 보내지 않습니다.")

        p1 = (
            f"대상 건 ID: {matter_id}\n"
            f"1단계 조사 담당(Claude 구독)입니다. sallim_find/sallim_take로 근거를 확인하고 "
            f"반드시 sallim_finish(matter_id='{matter_id}', last_model='claude-sub', handoff_reason='quota_relay_to_codex')로 "
            f"인수인계표를 남기세요.\n작업: {stage1_prompt}"
        )
        r1 = self._run_adapter_with_receipt_check(self.claude, matter_id, p1, timeout=timeout, on_event=on_event)
        wake_after_1 = self.ledger.load_wake(matter_id, include_locked=False)
        if not r1.finish_receipt:
            # 시스템 interrupted 체크포인트만 기록(가짜 완료 위조 금지!)
            facts = [f for f in self.ledger.list_facts(matter_id, include_locked=False) if int(f.get("grade", 0)) >= 2]
            wake_after_1 = self.ledger.save_wake(
                matter_id,
                hypothesis=f"1단계(Claude) 미완료 체크포인트({r1.outcome}): {r1.error[:120]}",
                verified_fact_ids=[f["id"] for f in facts[:10]],
                open_proposals=[stage2_prompt],
                last_model="claude-sub",
                handoff_reason="interrupted_relay_to_codex",
                actor="system",
                run_id=r1.run_id,
                status="interrupted",
            )

        _emit(
            on_event,
            {
                "type": "relay_handoff",
                "from": "claude-sub",
                "to": "codex-sub",
                "from_model": "claude-sub",
                "to_model": "codex-sub",
                "reason": "stage2",
            },
        )

        p2 = (
            f"대상 건 ID: {matter_id}\n"
            f"2단계 마감 담당(Codex 구독)입니다. 먼저 sallim_wake(matter_id='{matter_id}')로 "
            f"Claude가 남긴 인수인계표를 읽고 중복 없이 작업을 마감한 뒤 반드시 "
            f"sallim_finish(matter_id='{matter_id}', last_model='codex-sub', handoff_reason='relay_completed')를 호출하세요.\n"
            f"작업: {stage2_prompt}"
        )
        r2 = self._run_adapter_with_receipt_check(self.codex, matter_id, p2, timeout=timeout, on_event=on_event)
        wake_after_2 = self.ledger.load_wake(matter_id, include_locked=False)

        fallback_used = False
        off: BrainRunResult | None = None
        if not (r2.ok and r2.finish_receipt):
            # Codex가 실제 finish 영수증을 남기지 못했으면 절대 가짜 codex-sub 완료로 덮어쓰지 않고 정직하게 폴백!
            fallback_used = True
            off = self.offline.run(self.ledger, matter_id, stage2_prompt)
            wake_after_2 = self.ledger.load_wake(matter_id, include_locked=False)

        both_verified = bool(r1.finish_receipt and r2.finish_receipt)
        return {
            "ok": both_verified,
            "completed_by_model": both_verified,
            "outcome": "completed" if both_verified else "degraded_offline",
            "both_receipts_verified": both_verified,
            "matter_id": matter_id,
            "stage1_claude": r1.__dict__,
            "wake_after_stage1": wake_after_1,
            "stage2_codex": r2.__dict__,
            "fallback_offline": off.__dict__ if off else None,
            "fallback_used": fallback_used,
            "wake_after_stage2": wake_after_2,
        }


BrainOrchestrator = QuotaRelayOrchestrator
