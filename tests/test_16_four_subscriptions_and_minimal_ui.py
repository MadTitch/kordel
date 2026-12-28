"""졸업 시험 16: 4대 구독(Claude · GPT · Gemini · Grok) 자동 이어달리기 · xAI Grok 키체인 어댑터 · Zero-Dashboard 미니멀 봇 UI 검증."""

from __future__ import annotations

import http.cookiejar
import http.server
import json
import os
import re
import stat
import tempfile
import threading
import urllib.request
from pathlib import Path
from typing import Any

from kordel_brains import cli as kb_cli
from kordel_brains.center import BrainCenter
from kordel_brains.cli import SubscriptionCli
from kordel_brains.cloud import PROVIDERS, CloudLink, KeychainCloudBrainAdapter
from kordel_brains.net import Endpoint, redact
from kordel_brains.router import Prefs, Slot, plan
from kordel_brains.scan import BrainScanner
from kordel_brains.vault import Secret
from sallim_os import brain as brain_mod
from sallim_os.brain import (
    GEMINI_LOCKED_DOWN,
    GROK_LOCKED_DOWN,
    BrainOrchestrator,
    BrainRunResult,
    GeminiSubAdapter,
    GrokSubAdapter,
    _build_gemini_settings_json,
    _build_grok_config_toml,
)
from sallim_os.ingest import ingest_path
from sallim_os.ledger import Ledger
from sallim_os.maru import MaruServer, seed_maru_demo
from sallim_os.mobile import MobileCompanionServer
from sallim_os.jobs import BrainJobManager


def _opener() -> urllib.request.OpenerDirector:
    return urllib.request.build_opener(urllib.request.HTTPCookieProcessor(http.cookiejar.CookieJar()))


class _FakeVault:
    def __init__(self, secrets_map: dict[str, str]) -> None:
        self._map = dict(secrets_map)
        self.get_calls: list[str] = []

    def get(self, account: str) -> Secret:
        self.get_calls.append(account)
        return Secret(self._map[account])

    def items(self) -> list[dict[str, Any]]:
        return [{"account": k, "meta": {"last4": v[-4:]}} for k, v in self._map.items()]


class _LoopbackCloudLink(CloudLink):
    def endpoint(self, base: str = "") -> Endpoint:
        return Endpoint("http", "127.0.0.1", self.port, base)


def _start_mock_xai_server() -> tuple[http.server.ThreadingHTTPServer, dict[str, Any]]:
    state: dict[str, Any] = {"turns": 0, "paths": [], "auth_headers": [], "tool_results_seen": 0}

    class Handler(http.server.BaseHTTPRequestHandler):
        def log_message(self, format: str, *args: Any) -> None:
            return

        def do_GET(self) -> None:
            state["paths"].append(("GET", self.path))
            state["auth_headers"].append(self.headers.get("Authorization", ""))
            body = json.dumps({"data": [{"id": "grok-4"}, {"id": "grok-4-fast"}]}).encode("utf-8")
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def do_POST(self) -> None:
            length = int(self.headers.get("Content-Length") or "0")
            raw = self.rfile.read(length).decode("utf-8")
            req = json.loads(raw) if raw else {}
            state["paths"].append(("POST", self.path))
            state["auth_headers"].append(self.headers.get("Authorization", ""))
            state["turns"] += 1
            msgs = req.get("messages") or []
            tool_msgs = [m for m in msgs if m.get("role") == "tool"]
            state["tool_results_seen"] = len(tool_msgs)

            if state["turns"] == 1:
                resp = {
                    "id": "chatcmpl-grok-1",
                    "choices": [
                        {
                            "finish_reason": "tool_calls",
                            "message": {
                                "role": "assistant",
                                "content": None,
                                "tool_calls": [
                                    {
                                        "id": "call_grok_find",
                                        "type": "function",
                                        "function": {
                                            "name": "kordel_find",
                                            "arguments": json.dumps({"query": "리스본"}, ensure_ascii=False),
                                        },
                                    }
                                ],
                            },
                        }
                    ],
                }
            elif state["turns"] == 2:
                resp = {
                    "id": "chatcmpl-grok-2",
                    "choices": [
                        {
                            "finish_reason": "tool_calls",
                            "message": {
                                "role": "assistant",
                                "content": None,
                                "tool_calls": [
                                    {
                                        "id": "call_grok_finish",
                                        "type": "function",
                                        "function": {
                                            "name": "kordel_finish",
                                            "arguments": json.dumps(
                                                {
                                                    "hypothesis": "xAI Grok가 리스본 경비 문서를 확인했습니다.",
                                                    "verified_fact_ids": [],
                                                    "open_proposals": [],
                                                },
                                                ensure_ascii=False,
                                            ),
                                        },
                                    }
                                ],
                            },
                        }
                    ],
                }
            else:
                resp = {
                    "id": "chatcmpl-grok-3",
                    "choices": [
                        {
                            "finish_reason": "stop",
                            "message": {
                                "role": "assistant",
                                "content": "리스본 출장 경비 문서를 확인하고 정리했습니다.",
                            },
                        }
                    ],
                }

            body = json.dumps(resp, ensure_ascii=False).encode("utf-8")
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

    srv = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    t = threading.Thread(target=srv.serve_forever, daemon=True)
    t.start()
    return srv, state


def run_suite_16() -> dict:
    checks: list[tuple[str, bool, str]] = []

    with tempfile.TemporaryDirectory(prefix="kordel-test-s16-") as tmpdir:
        tmp = Path(tmpdir).resolve()
        db = tmp / "s16.db"
        ledger = Ledger(db)
        ledger.create_matter("m:open", "리스본 출장")
        ledger.create_matter("m:hush", "비밀 서랍", hush=True)
        doc = tmp / "trip.md"
        doc.write_text("리스본 출장 경비 합계는 2,480,000원이며 출발은 1월 9일 오전 10시 30분입니다.", encoding="utf-8")
        ingest_path(ledger, doc, matter_id="m:open")

        # ── 1. Gemini · Grok 격리 MCP 설정 · 금지 API 키 제거 · 마감 영수증 · hush=1 원격 차단 ──
        gem_cfg = _build_gemini_settings_json(db, run_id="run:gem1")
        grok_toml = _build_grok_config_toml(db, run_id="run:grok1")

        # 실행 가능한 모의 gemini / grok CLI 작성 (격리 설정 파일 및 환경변수 위생 검증)
        fake_gemini = tmp / "gemini"
        fake_gemini.write_text(
            "#!/usr/bin/env python3\n"
            "import json, os, pathlib, sys\n"
            "cfg_p = pathlib.Path('.gemini/settings.json')\n"
            "assert cfg_p.exists(), 'missing .gemini/settings.json'\n"
            "cfg = json.loads(cfg_p.read_text())\n"
            "assert 'sallim' in cfg['mcpServers']\n"
            "assert cfg['mcpServers']['sallim']['env']['SALLIM_RUN_ID'] == 'run:gem-live'\n"
            "assert 'GEMINI_API_KEY' not in os.environ and 'GOOGLE_API_KEY' not in os.environ\n"
            "assert '--output-format' in sys.argv and 'json' in sys.argv and '--approval-mode' in sys.argv and 'yolo' in sys.argv\n"
            "print(json.dumps({'response': 'Gemini 격리 MCP 응답 완료'}))\n",
            encoding="utf-8",
        )
        fake_gemini.chmod(fake_gemini.stat().st_mode | stat.S_IEXEC)

        fake_grok = tmp / "grok"
        fake_grok.write_text(
            "#!/usr/bin/env python3\n"
            "import json, os, pathlib, sys\n"
            "cfg_p = pathlib.Path('.grok/config.toml')\n"
            "assert cfg_p.exists(), 'missing .grok/config.toml'\n"
            "txt = cfg_p.read_text()\n"
            "assert '[mcp_servers.sallim]' in txt and 'run:grok-live' in txt\n"
            "assert 'XAI_API_KEY' not in os.environ\n"
            "assert '--format' in sys.argv and 'json' in sys.argv\n"
            "print(json.dumps({'response': 'Grok 격리 MCP 응답 완료'}))\n",
            encoding="utf-8",
        )
        fake_grok.chmod(fake_grok.stat().st_mode | stat.S_IEXEC)

        old_gem, old_grok = brain_mod.GEMINI_CLI, brain_mod.GROK_CLI
        old_env_gem = os.environ.get("GEMINI_API_KEY")
        old_env_xai = os.environ.get("XAI_API_KEY")
        os.environ["GEMINI_API_KEY"] = "should-be-stripped"
        os.environ["XAI_API_KEY"] = "xai-should-be-stripped"
        try:
            brain_mod.GEMINI_CLI = fake_gemini
            brain_mod.GROK_CLI = fake_grok
            gem_res = GeminiSubAdapter().run(db, "리스본 경비 확인", timeout=15, run_id="run:gem-live")
            grok_res = GrokSubAdapter().run(db, "리스본 경비 확인", timeout=15, run_id="run:grok-live")

            # SubscriptionCli hush=1 비밀 서랍 원격 차단 확인 (CLI 실행 전 차단!)
            run_hush_g = ledger.start_brain_run("m:hush", "gemini_subscription", model_label="Gemini 구독")
            hush_gem = SubscriptionCli("gemini", fake_gemini).run_matter(ledger, "m:hush", "비밀 확인", run=run_hush_g)
            run_hush_x = ledger.start_brain_run("m:hush", "grok_subscription", model_label="Grok 구독")
            hush_grok = SubscriptionCli("grok", fake_grok).run_matter(ledger, "m:hush", "비밀 확인", run=run_hush_x)
        finally:
            brain_mod.GEMINI_CLI = old_gem
            brain_mod.GROK_CLI = old_grok
            if old_env_gem is None:
                os.environ.pop("GEMINI_API_KEY", None)
            else:
                os.environ["GEMINI_API_KEY"] = old_env_gem
            if old_env_xai is None:
                os.environ.pop("XAI_API_KEY", None)
            else:
                os.environ["XAI_API_KEY"] = old_env_xai

        iso_ok = (
            GEMINI_LOCKED_DOWN
            and GROK_LOCKED_DOWN
            and gem_cfg["mcpServers"]["sallim"]["env"]["SALLIM_RUN_ID"] == "run:gem1"
            and "run_shell_command" in gem_cfg["tools"]["exclude"]
            and "[mcp_servers.sallim]" in grok_toml
            and "allow_shell = false" in grok_toml
            and 'SALLIM_RUN_ID = "run:grok1"' in grok_toml
            and gem_res.ok
            and "Gemini 격리 MCP" in gem_res.output_text
            and grok_res.ok
            and "Grok 격리 MCP" in grok_res.output_text
            and hush_gem.outcome == "blocked"
            and hush_gem.raw_meta.get("code") == "HUSH_REMOTE_FORBIDDEN"
            and hush_grok.outcome == "blocked"
            and hush_grok.raw_meta.get("code") == "HUSH_REMOTE_FORBIDDEN"
        )
        checks.append(
            (
                "Gemini · Grok 구독 어댑터 격리 MCP 설정 · API키 제거 · hush=1 비밀 서랍 원격 차단",
                iso_ok,
                f"gem_ok={gem_res.ok}, grok_ok={grok_res.ok}, hush_blocks=({hush_gem.outcome},{hush_grok.outcome})",
            )
        )

        # ── 2. 4자 순차 한도 초과 이어달리기 (Claude → GPT → Gemini → Grok) & router.plan 순서 ──
        orch = BrainOrchestrator(ledger)

        class _QuotaAdapter:
            def __init__(self, name: str, label: str, err: str) -> None:
                self.name = name
                self.model_label = label
                self._err = err

            def run(self, db_path: Path, prompt: str, *, timeout: int = 90, run_id: str = "", on_event=None) -> BrainRunResult:
                return BrainRunResult(
                    ok=False,
                    adapter=self.name,
                    model_label=self.model_label,
                    output_text="",
                    elapsed_ms=5,
                    quota_or_auth_issue=True,
                    error=self._err,
                    run_id=run_id,
                    outcome="failed",
                )

        class _FinishGrokAdapter:
            name = "grok_subscription"
            model_label = "grok-sub"

            def run(self, db_path: Path, prompt: str, *, timeout: int = 90, run_id: str = "", on_event=None) -> BrainRunResult:
                ledger.save_wake(
                    "m:open",
                    hypothesis="Grok이 Claude→GPT→Gemini 바통을 이어받아 경비 정리를 마쳤습니다.",
                    verified_fact_ids=[],
                    open_proposals=[],
                    last_model=self.model_label,
                    handoff_reason="relay_completed_by_grok",
                    actor="steward",
                    run_id=run_id,
                    status="completed",
                )
                return BrainRunResult(
                    ok=True,
                    adapter=self.name,
                    model_label=self.model_label,
                    output_text="Grok이 이어받아 완료했습니다.",
                    elapsed_ms=12,
                    run_id=run_id,
                )

        orch.claude = _QuotaAdapter("claude_subscription", "claude-sub", "429 rate limit exceeded")  # type: ignore[assignment]
        orch.codex = _QuotaAdapter("codex_subscription", "codex-sub", "usage limit reached")  # type: ignore[assignment]
        orch.gemini = _QuotaAdapter("gemini_subscription", "gemini-sub", "RESOURCE_EXHAUSTED quota")  # type: ignore[assignment]
        orch.grok = _FinishGrokAdapter()  # type: ignore[assignment]

        events: list[dict[str, Any]] = []
        relay_res = orch.ask("m:open", "리스본 경비 정리해 줘", mode="auto", on_event=events.append)
        chain_models = [c["model_label"] for c in relay_res["chain"]]
        handoff_pairs = [(e["from_model"], e["to_model"]) for e in events if e.get("type") == "relay_handoff"]
        final_wake = ledger.load_wake("m:open")

        # router.plan() 4대 구독 순서 및 hush=1 차단 검증
        test_slots = [
            Slot("grok", 4, "Grok 구독", "remote", "plan", True),
            Slot("gemini", 4, "Gemini 구독", "remote", "plan", True),
            Slot("codex", 4, "ChatGPT / GPT 구독", "remote", "plan", True),
            Slot("claude", 4, "Claude 구독", "remote", "plan", True),
            Slot("apple", 1, "맥 내장 AI", "device", "free", True),
        ]
        p_auto = plan(test_slots, hush=False, prefs=Prefs(default="auto"))
        p_hush = plan(test_slots, hush=True, prefs=Prefs(default="auto"))

        relay_ok = (
            relay_res["ok"] is True
            and relay_res["completed_by_model"] is True
            and relay_res["outcome"] == "completed"
            and chain_models == ["claude-sub", "codex-sub", "gemini-sub", "grok-sub"]
            and handoff_pairs
            == [
                ("claude-sub", "codex-sub"),
                ("codex-sub", "gemini-sub"),
                ("gemini-sub", "grok-sub"),
            ]
            and final_wake is not None
            and final_wake["last_model"] == "grok-sub"
            and [s.id for s in p_auto.order] == ["claude", "codex", "gemini", "grok", "apple"]
            and [s.id for s in p_hush.order] == ["apple"]
        )
        checks.append(
            (
                "4자 순차 한도 초과 이어달리기 (Claude → GPT → Gemini → Grok) & wake v2 영수증 검증",
                relay_ok,
                f"chain={chain_models}, handoffs={len(handoff_pairs)}, plan={[s.id for s in p_auto.order]}",
            )
        )

        # ── 3. xAI Grok 클라우드 키체인 어댑터(api.x.ai/v1/chat/completions) tool-calling 왕복 ──
        xai_prov = PROVIDERS.get("xai")
        mock_srv, mock_state = _start_mock_xai_server()
        try:
            fake_vault = _FakeVault({"xai:api_key": "xai-test-secret-token-998877"})
            link = _LoopbackCloudLink(xai_prov, fake_vault, port=mock_srv.server_port)  # type: ignore[arg-type]
            adapter = KeychainCloudBrainAdapter(link)
            run_x = ledger.start_brain_run("m:open", adapter.name, model_label="xAI Grok")
            x_res = adapter.run_matter(ledger, "m:open", "리스본 경비 문서를 찾아 정리해 줘", run=run_x, timeout=15)

            # hush=1에서는 키체인/네트워크를 건드리기 전에 즉시 차단!
            before_vault_calls = len(fake_vault.get_calls)
            run_xh = ledger.start_brain_run("m:hush", adapter.name, model_label="xAI Grok")
            xh_res = adapter.run_matter(ledger, "m:hush", "비밀 확인", run=run_xh, timeout=15)
            after_vault_calls = len(fake_vault.get_calls)
        finally:
            mock_srv.shutdown()
            mock_srv.server_close()

        xai_ok = (
            xai_prov is not None
            and xai_prov.host == "api.x.ai"
            and xai_prov.base == "/v1"
            and "grok-4" in xai_prov.prefer
            and xai_prov.account == "xai:api_key"
            and x_res.ok is True
            and x_res.finish_receipt is True
            and "리스본" in x_res.output_text
            and ("POST", "/v1/chat/completions") in mock_state["paths"]
            and mock_state["turns"] == 3
            and mock_state["tool_results_seen"] >= 2
            and xh_res.outcome == "blocked"
            and before_vault_calls == after_vault_calls
            and "xai-test-secret" not in redact("err xai-test-secret-token-998877")
        )
        checks.append(
            (
                "xAI Grok 클라우드 키체인 어댑터(grok-4 · OpenAI 호환 tool-calling 왕복 · hush=1 키체인 무접촉)",
                xai_ok,
                f"turns={mock_state['turns']}, tools_seen={mock_state['tool_results_seen']}, hush={xh_res.outcome}",
            )
        )

        # ── 4. /brains 및 /api/brains 4대 구독 상시 노출 검증 (CLI 미설치 환경 포함) ──
        scanner_partial = BrainScanner(
            apple=lambda: {"available": True, "reason": "", "contextSize": 4096, "localeSupported": True},
            find=lambda name: Path("/usr/local/bin/claude") if name == "claude" else None,
            specs=lambda: (32.0, 120_000_000_000),
            ports={},
        )
        center_s16 = BrainCenter(scanner_partial, prefs_path=tmp / "brains_s16.json")
        seed_maru_demo(ledger, matter_id="m:ui_demo", force=True)
        srv = MaruServer(ledger, matter_id="m:ui_demo", port=0, center=center_s16, mobile_bind_host="127.0.0.1", mobile_port=0)
        srv.start(background=True)
        try:
            op = _opener()
            with op.open(srv.url, timeout=5) as r_main:
                main_html = r_main.read().decode("utf-8")
            with op.open(f"{srv.base_url}/brains", timeout=5) as r_br:
                brains_html = r_br.read().decode("utf-8")
            brains_api = json.loads(op.open(f"{srv.base_url}/api/brains", timeout=5).read().decode("utf-8"))

            subs = brains_api.get("subscriptions") or []
            sub_ids = [s["id"] for s in subs]
            sub_names = [s["name"] for s in subs]
            cli_group = next((g for g in brains_api.get("groups") or [] if g["id"] == "cli"), {})
            cli_card_ids = [c["id"] for c in cli_group.get("cards") or []]

            # 데스크톱 /api/effect/cancel · /api/multi-brain/status · /api/rooms 동작 확인
            st_now = json.loads(op.open(f"{srv.base_url}/api/state?matter_id=m:ui_demo", timeout=5).read().decode("utf-8"))
            mb_status = json.loads(op.open(f"{srv.base_url}/api/multi-brain/status", timeout=5).read().decode("utf-8"))
            first_eff = (st_now.get("effects") or [{}])[0]
            csrf_hdr = {"X-Kordel-CSRF": srv.csrf_token, "Content-Type": "application/json"}
            cancel_res = {}
            if first_eff.get("id"):
                with op.open(
                    urllib.request.Request(
                        f"{srv.base_url}/api/effect/cancel",
                        data=json.dumps({"effect_id": first_eff["id"]}).encode("utf-8"),
                        headers=csrf_hdr,
                        method="POST",
                    ),
                    timeout=5,
                ) as cr:
                    cancel_res = json.loads(cr.read().decode("utf-8"))

            with op.open(
                urllib.request.Request(
                    f"{srv.base_url}/api/rooms",
                    data=json.dumps({"title": "봄 신제품 출시 점검", "kind": "group", "participants": ["claude", "gpt", "gemini", "grok"]}).encode("utf-8"),
                    headers=csrf_hdr,
                    method="POST",
                ),
                timeout=5,
            ) as rr:
                room_res = json.loads(rr.read().decode("utf-8"))

            # 모바일 최소 UI HTML 검증
            jobs_m = BrainJobManager(ledger)
            mob = MobileCompanionServer(ledger, jobs_m, matter_id="m:open", bind_host="127.0.0.1", port=0, advertise_host="127.0.0.1")
            mob.start()
            try:
                pair = mob.issue_pair_qr()
                mop = _opener()
                mob_html = mop.open(pair["pair_url"], timeout=5).read().decode("utf-8")
            finally:
                mob.stop()
                jobs_m.shutdown()
        finally:
            srv.stop()

        brains_4_ok = (
            sub_ids == ["claude", "chatgpt", "gemini", "grok"]
            and set(cli_card_ids) == {"claude", "codex", "gemini", "grok"}
            and all(n in " ".join(sub_names) for n in ("Claude", "ChatGPT", "Gemini", "Grok"))
            and subs[0]["connected"] is True
            and subs[2]["connected"] is False
            and subs[3]["connected"] is False
            and "<details class=\"fold\"" in brains_html
            and "Muse Glimmer 1.5 30B" in brains_html
            and "API 키로 직접 연결" in brains_html
        )
        checks.append(
            (
                "/brains · /api/brains 4대 구독(Claude · ChatGPT · Gemini · Grok) 상시 노출 & 접힘 구성",
                brains_4_ok,
                f"subs={sub_ids}, cli_cards={cli_card_ids}",
            )
        )

        # ── 5. Kordel 고유 순백·고대비 UI · 미색 0건 · 손톱 테두리 0건 · VibeLabs 모방 0건 · 두뇌 여력 실시간 연동 검증 ──
        mb_agents = mb_status.get("agents") or []
        repo_root = Path(__file__).resolve().parent.parent
        ui_files = (
            repo_root / "sallim_os" / "maru_ui.html",
            repo_root / "sallim_os" / "mobile_ui.html",
            repo_root / "sallim_os" / "lounge_ui.html",
            repo_root / "sallim_os" / "messenger_ui.html",
            repo_root / "kordel_brains" / "brains.html",
            repo_root / "sallim_os" / "lens" / "builder.py",
        )
        nail_re = re.compile(r"border-left\s*:\s*[2-9](?:\.\d+)?px|box-shadow\s*:[^;{}]*inset\s+[2-9](?:\.\d+)?px", re.I)
        warm_hex_banned = (
            "FCFBF9",
            "FAF9F6",
            "FAF8F4",
            "F7F5EE",
            "F6F4EC",
            "F5F4F0",
            "F3F1EA",
            "F1EFE9",
            "EFECE6",
            "EDEBE4",
            "EDEAE2",
            "E6E3DC",
            "E5E2D9",
            "E2DFD7",
            "DAD6CC",
            "D8D3C6",
            "78756E",
            "6F6C65",
            "1C1B18",
        )
        warm_re = re.compile(r"(?:#|%23)(?:" + "|".join(warm_hex_banned) + r")\b", re.I)
        vibelabs_banned = (
            "단체채팅방 만들기",
            "단체채팅방",
            "개인 비서",
            "에이전트 초대",
            "작업 과정 — 생각",
            "메시지를 보내면 참여 모델이 답합니다",
            "제품-출시-기획",
            "리스본-출장-준비",
        )
        nail_hits: list[str] = []
        vibe_hits: list[str] = []
        warm_hits: list[str] = []
        emoji_hits: list[str] = []
        edu_hits: list[str] = []
        priv_hits: list[str] = []
        emoji_re = re.compile(r"[\U0001F300-\U0001FAFF\u2600-\u27BF]")
        edu_banned = ("강사", "학원", "수강생", "문제지", "시험지")
        crisp_ok = True
        for uf in ui_files:
            txt = uf.read_text(encoding="utf-8")
            if nail_re.search(txt):
                nail_hits.append(uf.name)
            for m in warm_re.finditer(txt):
                warm_hits.append(f"{uf.name}:{m.group(0)}")
            if "#FFFFFF" not in txt.upper() or "#09090B" not in txt.upper():
                crisp_ok = False
            for term in vibelabs_banned:
                if term in txt:
                    vibe_hits.append(f"{uf.name}:{term}")
            if uf.name == "messenger_ui.html":
                if emoji_re.search(txt):
                    emoji_hits.append(uf.name)
                for et in edu_banned:
                    if et in txt:
                        edu_hits.append(f"{uf.name}:{et}")
                if "propotato" in txt.lower():
                    priv_hits.append(uf.name)

        minimal_ok = (
            len(nail_hits) == 0
            and len(vibe_hits) == 0
            and len(warm_hits) == 0
            and len(emoji_hits) == 0
            and len(edu_hits) == 0
            and len(priv_hits) == 0
            and crisp_ok
            and 'id="kordelSidebar"' in main_html
            and 'id="btnNewChat"' in main_html
            and "오늘" in main_html
            and "메신저" in main_html
            and 'href="/messages"' in main_html
            and "라운지" in main_html
            and "코딩 작업실" in main_html
            and "진행 중" in main_html
            and 'id="brainCapacityBox"' in main_html
            and "두뇌 여력" in main_html
            and "연결 설정" in main_html
            and 'id="btnBrainChip"' in main_html
            and "trace-toggle" in main_html
            and "본체 도장 대기" in main_html
            and "도장 찍기" in main_html
            and "잠시 보류" in main_html
            and "composer-capsule" in main_html
            and 'id="btnMention"' in main_html
            and 'id="btnStop"' in main_html
            and 'id="promptInput"' in main_html
            and 'id="decisionSlot"' in main_html
            and 'id="dropVeil"' in main_html
            and 'href="/brains"' in main_html
            and 'href="/lounge"' in main_html
            and 'id="boardModal"' in main_html
            and 'id="quotaBar"' not in main_html
            and "무결성 감사" not in main_html
            and "해시 사슬" not in main_html
            and "검증 지문" not in main_html
            and "고정 메모" not in main_html
            and "말 버퍼 담기" not in main_html
            and mb_status.get("ok") is True
            and len(mb_agents) == 4
            and all("remaining_pct" in a and "used_week_pct" in a for a in mb_agents)
            and room_res.get("ok") is True
            and room_res.get("room", {}).get("participants") == ["claude", "gpt", "gemini", "grok"]
            and cancel_res.get("ok") is True
            and cancel_res.get("state") == "cancelled"
            and "말 버퍼 담기" not in mob_html
            and "오늘 요약" not in mob_html
            and 'id="promptInput"' in mob_html
        )
        checks.append(
            (
                "Kordel 순백·고대비 UI (미색 0건 · 손톱 테두리 0건 · VibeLabs 모방 0건 · 두뇌 여력 실시간 연동 · /api/rooms)",
                minimal_ok,
                f"warm={warm_hits}, nails={nail_hits}, vibe={vibe_hits}, crisp={crisp_ok}, agents={len(mb_agents)}, room={room_res.get('room', {}).get('title')}, cancel={cancel_res.get('state')}",
            )
        )

    passed = sum(1 for _, ok, _ in checks if ok)
    return {
        "suite": "16. 4대 구독(Claude·GPT·Gemini·Grok) 이어달리기 · xAI 키체인 · Zero-Dashboard 미니멀 봇 UI",
        "passed": passed,
        "total": len(checks),
        "checks": checks,
    }


if __name__ == "__main__":
    r = run_suite_16()
    print(json.dumps(r, ensure_ascii=False, indent=2))
    raise SystemExit(0 if r["passed"] == r["total"] else 1)
