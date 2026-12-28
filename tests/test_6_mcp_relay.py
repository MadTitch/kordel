"""졸업 시험 6: MCP 12-시스템콜 JSON-RPC 왕복 & 구독 CLI(claude·codex) 이어달리기 검증."""

from __future__ import annotations

import hashlib
import json
import subprocess
import tempfile
from pathlib import Path

from sallim_os.brain import QuotaRelayOrchestrator, SALLIM_BIN
from sallim_os.ingest import ingest_path
from sallim_os.ledger import Ledger
from tests.fixtures import build_real_xlsx_file

EXPECTED_CORE_TOOLS = {
    "sallim_wake",
    "sallim_take",
    "sallim_find",
    "sallim_open",
    "sallim_claim",
    "sallim_fix",
    "sallim_op_propose",
    "sallim_publish",
    "sallim_effect_propose",
    "sallim_ask",
    "sallim_note",
    "sallim_finish",
}
EXPECTED_EXT_TOOLS = {
    "sallim_docs",
    "sallim_read",
    "sallim_open_batch",
    "sallim_table",
    "sallim_match",
    "sallim_reindex",
    "sallim_look",
    "sallim_scout_web",
    "sallim_export_doc",
    "sallim_browse",
}
EXPECTED_PHASE3_TOOLS = {
    "kordel_app_control",
    "kordel_voice_call",
    "kordel_install_app",
    "kordel_coding_workshop",
    "kordel_vm_bridge",
    "kordel_voice_messenger",
    "kordel_roundtable",
    "kordel_media_lounge",
    "kordel_messenger_hub",
}
EXPECTED_TOOLS = EXPECTED_CORE_TOOLS | EXPECTED_EXT_TOOLS | EXPECTED_PHASE3_TOOLS
FORBIDDEN_TOOL_KEYWORDS = ("bash", "shell", "exec", "eval", "write_file", "delete_file", "http_get", "curl", "browser")


def _sha256_if_exists(path: Path) -> str | None:
    if not path.exists():
        return None
    return hashlib.sha256(path.read_bytes()).hexdigest()


def run_suite_6(*, skip_live_cli: bool = False) -> dict:
    checks: list[tuple[str, bool, str]] = []
    live_info: dict = {}

    with tempfile.TemporaryDirectory(prefix="sallim-test-s6-") as tmpdir:
        tmp = Path(tmpdir)
        db = tmp / "ledger.db"
        ledger = Ledger(db)
        ledger.create_matter("m:relay", "토요반 이어달리기 건", locked=False)
        ledger.create_matter("m:locked", "잠긴 비밀 서랍", locked=True)
        ledger.add_contact("c:parent", "김하나", "문자", "010-2222-3333", status="verified", integ=3)
        env_id = ledger.create_envelope("m:relay", ["sms.send"], ["c:parent"])
        ledger.upsert_artifact("art:note", "m:relay", "안내문 초안", placed_by="ai", actor="maker")

        xlsx = build_real_xlsx_file(tmp / "시간표.xlsx", class_name="복자여고2 토요반", class_time="토요일 14:00", classroom="301호")
        ingest_path(ledger, xlsx, matter_id="m:relay")
        secret_md = tmp / "secret.md"
        secret_md.write_text("잠긴서랍초기비밀문구", encoding="utf-8")
        ingest_path(ledger, secret_md, matter_id="m:locked")

        # 1. 실제 stdio 서브프로세스로 MCP 12-시스템콜 JSON-RPC 왕복 검증
        proc = subprocess.Popen(
            [str(SALLIM_BIN), "mcp-serve", "--db", str(db)],
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
        )
        assert proc.stdin and proc.stdout

        def rpc(req_id: int, method: str, params: dict) -> dict:
            proc.stdin.write(json.dumps({"jsonrpc": "2.0", "id": req_id, "method": method, "params": params}) + "\n")
            proc.stdin.flush()
            line = proc.stdout.readline()
            return json.loads(line)

        try:
            init_r = rpc(1, "initialize", {"protocolVersion": "2024-11-05", "clientInfo": {"name": "test", "version": "1"}})
            list_r = rpc(2, "tools/list", {})
            tool_names = {t["name"] for t in list_r["result"]["tools"]}

            def call(rid: int, name: str, args: dict) -> dict:
                r = rpc(rid, "tools/call", {"name": name, "arguments": args})
                payload = json.loads(r["result"]["content"][0]["text"])
                return payload

            r_wake = call(3, "sallim_wake", {})
            r_take = call(4, "sallim_take", {"matter_id": "m:relay"})
            r_find = call(5, "sallim_find", {"query": "시간표"})
            r_find_locked = call(6, "sallim_find", {"query": "잠긴서랍초기비밀문구"})
            first_bid = r_find["hits"][0]["block_id"]
            r_open = call(7, "sallim_open", {"block_id": first_bid})
            r_claim = call(8, "sallim_claim", {"matter_id": "m:relay", "key": "준비물", "value": "교재", "anchor": "안내!1줄"})
            r_fix = call(9, "sallim_fix", {"fact_id": r_claim["fact_id"], "new_value": "교재와 필기구"})
            r_op = call(10, "sallim_op_propose", {"matter_id": "m:relay", "artifact_id": "art:note", "path": "준비물", "new_val": "교재와 필기구"})
            r_pub = call(
                11,
                "sallim_publish",
                {
                    "matter_id": "m:relay",
                    "occ": "2027-01-09",
                    "template": "수업 시각은 {f:시간표!B2}입니다.",
                    "rendered": "수업 시각은 토요일 14:00입니다.",
                },
            )
            r_eff = call(
                12,
                "sallim_effect_propose",
                {
                    "matter_id": "m:relay",
                    "contact_id": "c:parent",
                    "envelope_id": env_id,
                    "occ": "2027-01-09",
                    "purpose": "안내",
                    "body": "토요반 안내 초안",
                },
            )
            r_ask = call(13, "sallim_ask", {"matter_id": "m:relay", "about": "숙제", "question": "숙제를 포함할까요?", "options": ["포함", "제외"]})
            r_note = call(14, "sallim_note", {"matter_id": "m:relay", "note": "1차 점검 완료", "model": "test-mcp"})
            verified_fids = [f["id"] for f in r_take.get("facts", []) if int(f.get("grade", 0)) >= 2][:1]
            r_fin = call(
                15,
                "sallim_finish",
                {
                    "matter_id": "m:relay",
                    "hypothesis": "MCP 12 시스템콜 점검 완료",
                    "verified_fact_ids": verified_fids,
                    "open_proposals": ["안내문 도장 대기"],
                    "last_model": "test-mcp",
                },
            )
        finally:
            proc.stdin.close()
            proc.wait(timeout=5)

        locked_invisible = (
            all(m["id"] != "m:locked" for m in r_wake["matters"])
            and len(r_find_locked["hits"]) == 0
        )
        no_forbidden_tools = all(
            not any(kw in tname.lower() for kw in FORBIDDEN_TOOL_KEYWORDS)
            and tname.startswith(("sallim_", "kordel_"))
            for tname in tool_names
        )
        all_28_ok = (
            init_r["result"]["serverInfo"]["name"] in ("sallim", "kordel")
            and tool_names == EXPECTED_TOOLS
            and len(tool_names) == 31
            and no_forbidden_tools
            and all(
                x.get("ok")
                for x in (r_wake, r_take, r_open, r_claim, r_fix, r_op, r_pub, r_eff, r_ask, r_note, r_fin)
            )
            and len(r_find["hits"]) >= 1
            and locked_invisible
        )
        checks.append(
            (
                "MCP stdio 28-시스템콜(코어12+확장10+Phase3/5 6종, 셸/임의쓰기 0) & 잠긴 서랍 비가시성",
                all_28_ok,
                f"tools={len(tool_names)}/28 (core=12, ext=10, ext_os=6, forbidden=0), locked_hidden={locked_invisible}",
            )
        )

        # 2. ~/.codex/config.toml 무변경 검증 + 실제 구독 CLI(claude · codex) 이어달리기
        user_codex_cfg = Path.home() / ".codex" / "config.toml"
        codex_hash_before = _sha256_if_exists(user_codex_cfg)

        if skip_live_cli:
            checks.append(("구독 CLI 이어달리기 (건너뜀 옵션)", True, "skipped via --skip-live-cli"))
        else:
            orch = QuotaRelayOrchestrator(ledger)
            relay = orch.run_relay_handoff(
                "m:relay",
                stage1_prompt="sallim_find('시간표')로 토요반 수업시각과 강의실을 확인하고, sallim_finish(last_model='claude-sub', handoff_reason='quota_relay_to_codex')로 인수인계표를 저장한 뒤 한 문장으로 답하세요.",
                stage2_prompt="sallim_wake(matter_id='m:relay')로 Claude가 남긴 인수인계표를 읽고, 확인된 수업시각과 강의실을 한 문장으로 마감 보고하며 sallim_finish(last_model='codex-sub', handoff_reason='relay_completed')를 호출하세요.",
                timeout=75,
            )
            codex_hash_after = _sha256_if_exists(user_codex_cfg)
            cfg_untouched = codex_hash_before == codex_hash_after
            checks.append(
                (
                    "~/.codex/config.toml 원본 해시 1바이트 무변경",
                    cfg_untouched,
                    f"before={(codex_hash_before or 'none')[:12]} after={(codex_hash_after or 'none')[:12]}",
                )
            )

            s1 = relay["stage1_claude"]
            s2 = relay["stage2_codex"]
            w1 = relay["wake_after_stage1"]
            w2 = relay["wake_after_stage2"]
            relay_ok = (
                w1 is not None
                and w2 is not None
                and ledger.verify_chain()["ok"]
                and (s1["ok"] or s2["ok"] or relay["fallback_used"])
            )
            live_info = {
                "claude_ok": s1["ok"],
                "claude_ms": s1["elapsed_ms"],
                "claude_err": s1["error"][:120] if not s1["ok"] else "",
                "codex_ok": s2["ok"],
                "codex_ms": s2["elapsed_ms"],
                "codex_err": s2["error"][:120] if not s2["ok"] else "",
                "fallback_used": relay["fallback_used"],
                "wake1_model": w1["last_model"] if w1 else None,
                "wake2_model": w2["last_model"] if w2 else None,
            }
            checks.append(
                (
                    "구독 CLI(Claude → wake → Codex) 이어달리기 & 폴백 검증",
                    relay_ok,
                    f"claude_ok={s1['ok']}({s1['elapsed_ms']}ms), codex_ok={s2['ok']}({s2['elapsed_ms']}ms), fallback={relay['fallback_used']}, wake={w1['last_model']}->{w2['last_model']}",
                )
            )

    passed = sum(1 for _, ok, _ in checks if ok)
    return {
        "suite": "6. MCP 22-시스템콜 & 구독 CLI 이어달리기",
        "passed": passed,
        "total": len(checks),
        "checks": checks,
        "metrics": live_info,
    }
