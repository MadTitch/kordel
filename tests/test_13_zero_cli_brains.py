"""졸업 시험 13: Phase 3B — 4계층 무설치 두뇌(macOS 26 apple-llm · 로컬/클라우드/OAuth/키체인) · 비밀 서랍(hush=1) 2중 봉합 · 두뇌 연결 센터 & Muse Glimmer 1.5 디스크 가드."""

from __future__ import annotations

import http.cookiejar
import json
import tempfile
import urllib.error
import urllib.parse
import urllib.request
from pathlib import Path

from kordel_brains.apple import AppleBridge, apple_status, helper_path
from kordel_brains.center import BrainCenter
from kordel_brains.cloud import PROVIDERS
from kordel_brains.engine import CATALOG
from kordel_brains.oauth import pkce
from kordel_brains.router import Prefs, Slot, plan
from kordel_brains.scan import BrainScanner
from kordel_brains.scope import Clearance, PrivacyAbort, RunScope, ScopedDispatcher
from kordel_brains.vault import SERVICE as VAULT_SERVICE, Secret
from sallim_os.brain import CODEX_LOCKED_DOWN, _build_codex_config_toml
from sallim_os.ingest import ingest_path
from sallim_os.ledger import Ledger
from sallim_os.maru import MaruServer


def _opener() -> urllib.request.OpenerDirector:
    return urllib.request.build_opener(urllib.request.HTTPCookieProcessor(http.cookiejar.CookieJar()))


def run_suite_13() -> dict:
    checks: list[tuple[str, bool, str]] = []

    with tempfile.TemporaryDirectory(prefix="kordel-test-s13-") as tmpdir:
        tmp = Path(tmpdir).resolve()

        # ── 1. 실제 macOS 26 apple-llm (FoundationModels) 온디바이스 상태 + 실시간 추론 왕복 ──
        hp = helper_path()
        st = apple_status(timeout=8.0)
        live_reply = ""
        if st.get("available"):
            with AppleBridge() as br:
                br.call("open", instructions="숫자만 짧게 답하세요.", tools=[], prewarm=False)
                resp = br.call("respond", prompt="2 더하기 3은?", max_tokens=24, timeout=25.0)
                live_reply = str(resp.get("text") or "").strip()
        apple_ok = (
            hp.exists()
            and st.get("available") is True
            and st.get("onDevice") is True
            and st.get("contextSize", 0) >= 2048
            and ("5" in live_reply or "다섯" in live_reply)
        )
        checks.append(
            (
                "Phase 3B 실제 macOS 26 apple-llm(FoundationModels) 온디바이스 상태 & 실시간 추론 왕복",
                apple_ok,
                f"bin={hp.name}, os={st.get('os')}, ctx={st.get('contextSize')}, reply={live_reply!r}",
            )
        )

        # ── 2. 4계층 라우터(router.plan) · OAuth 2.0 PKCE · Keychain Vault 위생 · 5대 클라우드 프로바이더 ──
        verifier, challenge = pkce()
        sec = Secret("sk-super-secret-value-123456")
        slots = [
            Slot("apple", 1, "이 맥의 내장 모델", "device", "free", True),
            Slot("local", 2, "로컬 모델", "device", "free", True),
            Slot("anthropic", 3, "Claude", "remote", "metered", True),
            Slot("chatgpt", 3, "ChatGPT", "remote", "plan", True),
            Slot("claude", 4, "Claude 구독", "remote", "plan", True),
        ]
        # 비밀 서랍(hush=1)에서는 사용자가 Claude를 기본값으로 골라 두었어도 원격 두뇌가 계획에 0건 포함!
        p_hush = plan(slots, hush=True, prefs=Prefs(default="anthropic"))
        p_open = plan(slots, hush=False, prefs=Prefs(default="auto"))
        p_dev = plan(slots, hush=False, prefs=Prefs(device_only=True))

        tier_ok = (
            len(verifier) >= 43
            and len(challenge) >= 43
            and verifier != challenge
            and VAULT_SERVICE == "app.kordel.credentials"
            and "sk-super-secret" not in str(sec)
            and "sk-super-secret" not in repr(sec)
            and sec.reveal() == "sk-super-secret-value-123456"
            and {"anthropic", "openai", "google", "chatgpt", "openrouter"}.issubset(set(PROVIDERS.keys()))
            and all(s.where == "device" for s in p_hush.order)
            and all(s.where == "device" for s in p_dev.order)
            and len(p_open.order) >= 2
        )
        checks.append(
            (
                "Phase 3B 4계층 라우터 · OAuth PKCE · Keychain(app.kordel.credentials) 위생 · 5대 클라우드 어댑터",
                tier_ok,
                f"hush_order={[s.id for s in p_hush.order]}, dev_only={[s.id for s in p_dev.order]}, providers={len(PROVIDERS)}",
            )
        )

        # ── 3. 비밀 서랍(hush=1) 2중 누출 차단: ScopedDispatcher + Codex 봉쇄 + Mobile 비노출 ──
        db = tmp / "hush.db"
        ledger = Ledger(db)
        ledger.create_matter("m:open", "일반 건", locked=False, hush=False)
        ledger.create_matter("m:hush", "비밀 서랍 건", locked=False, hush=True)

        shared_secret_file = tmp / "shared_secret.md"
        shared_secret_file.write_text("기밀카나리문구_HUSH_991122: 절대 외부 유출 금지", encoding="utf-8")
        open_file = tmp / "open_notice.md"
        open_file.write_text("일반 토요반 안내: 301호 오후 2시", encoding="utf-8")
        ingest_path(ledger, open_file, matter_id="m:open")
        ingest_path(ledger, shared_secret_file, matter_id="m:hush")
        # 동일 해시 문서를 일반 건에도 복사 색인
        ingest_path(ledger, shared_secret_file, matter_id="m:open")

        # (a) 원격 ScopedDispatcher는 hush=1 건 즉시 차단
        run_hush = ledger.start_brain_run("m:hush", "test_remote", model_label="remote-test")
        hush_remote_blocked = False
        try:
            ScopedDispatcher(
                ledger,
                RunScope("m:hush", run_hush["id"], int(run_hush["start_seq"]), "test_remote", "remote-test", Clearance.REMOTE),
            )
        except PrivacyAbort:
            hush_remote_blocked = True

        # (b) 온디바이스 ScopedDispatcher는 hush=1 건 정상 열람
        dev_disp = ScopedDispatcher(
            ledger,
            RunScope("m:hush", run_hush["id"], int(run_hush["start_seq"]), "apple", "apple-local", Clearance.DEVICE),
        )
        dev_find = dev_disp.call("sallim_find", {"query": "기밀카나리문구"})

        # (c) 열린 건에서 원격 ScopedDispatcher는 비밀 서랍과 동일 SHA-256인 문서를 자동 제외(withheld)
        run_open = ledger.start_brain_run("m:open", "test_remote", model_label="remote-test")
        rem_open = ScopedDispatcher(
            ledger,
            RunScope("m:open", run_open["id"], int(run_open["start_seq"]), "test_remote", "remote-test", Clearance.REMOTE),
        )
        rem_find_secret = rem_open.call("sallim_find", {"query": "기밀카나리문구"})
        rem_secret_hits = len(rem_find_secret.payload.get("hits") or [])

        # (d) Codex TOML 셸/파일읽기 봉쇄 확인
        ctoml = _build_codex_config_toml(db, run_id="run:hushcheck")
        codex_locked = (
            CODEX_LOCKED_DOWN
            and 'default_permissions = "kordel"' in ctoml
            and '":root" = "deny"' in ctoml
            and "shell_tool = false" in ctoml
            and "unified_exec = false" in ctoml
        )

        # (e) 모바일에서 hush=1 건 완전 비노출 확인 (목록, state, find)
        srv = MaruServer(ledger, matter_id="m:open", port=0, mobile_bind_host="127.0.0.1", mobile_port=0)
        srv.start(background=True)
        try:
            mac_hdr = {"X-Kordel-Token": srv.session_token, "Content-Type": "application/json"}
            with urllib.request.urlopen(
                urllib.request.Request(f"{srv.base_url}/api/mobile/pair-qr", data=b"{}", headers=mac_hdr, method="POST"),
                timeout=5,
            ) as pr:
                pair_url = json.loads(pr.read().decode("utf-8"))["pair_url"]
            mob_op = _opener()
            mob_op.open(pair_url, timeout=5).read()
            mob_base = srv.mobile.base_url

            mob_state = json.loads(mob_op.open(f"{mob_base}/m/api/state", timeout=5).read().decode("utf-8"))
            hush_in_mob_list = any(m["id"] == "m:hush" for m in mob_state.get("matters") or [])
            mob_hush_state_code = 0
            try:
                mob_op.open(f"{mob_base}/m/api/state?matter_id=m:hush", timeout=5)
            except urllib.error.HTTPError as e:
                mob_hush_state_code = e.code

            mob_find_res = json.loads(
                mob_op.open(f"{mob_base}/m/api/find?q={urllib.parse.quote('기밀카나리문구')}", timeout=5).read().decode("utf-8")
            )
            hush_in_mob_find = any(h.get("matter_id") == "m:hush" for h in mob_find_res.get("hits") or [])

            # ── 4. /brains 두뇌 연결 센터 HTTP/UI 및 /api/matters/<id>/hush 토글 ──
            mac_op = _opener()
            mac_op.open(srv.url, timeout=5).read()
            brains_html = mac_op.open(f"{srv.base_url}/brains", timeout=5).read().decode("utf-8")
            brains_json = json.loads(mac_op.open(f"{srv.base_url}/api/brains", timeout=5).read().decode("utf-8"))

            csrf_hdr = {"X-Kordel-CSRF": srv.csrf_token, "Content-Type": "application/json"}
            with mac_op.open(
                urllib.request.Request(
                    f"{srv.base_url}/api/matters/m:open/hush",
                    data=json.dumps({"hush": True}).encode("utf-8"),
                    headers=csrf_hdr,
                    method="POST",
                ),
                timeout=5,
            ) as hr:
                hush_toggle = json.loads(hr.read().decode("utf-8"))
            with mac_op.open(
                urllib.request.Request(
                    f"{srv.base_url}/api/matters/m:open/hush",
                    data=json.dumps({"hush": False}).encode("utf-8"),
                    headers=csrf_hdr,
                    method="POST",
                ),
                timeout=5,
            ) as hr2:
                hush_untoggle = json.loads(hr2.read().decode("utf-8"))
        finally:
            srv.stop()

        hush_ok = (
            hush_remote_blocked
            and dev_find.ok
            and len(dev_find.payload.get("hits") or []) >= 1
            and rem_open.withheld_docs == 1
            and rem_secret_hits == 0
            and codex_locked
            and not hush_in_mob_list
            and mob_hush_state_code == 403
            and not hush_in_mob_find
        )
        checks.append(
            (
                "Phase 3B 비밀 서랍(hush=1) 2중 누출 봉합 (ScopedDispatcher · 동일해시 차단 · Codex 봉쇄 · 모바일 403)",
                hush_ok,
                f"remote_blocked={hush_remote_blocked}, withheld={rem_open.withheld_docs}, rem_hits={rem_secret_hits}, mob_code={mob_hush_state_code}",
            )
        )

        center_ui_ok = (
            "두뇌 연결 센터" in brains_html
            and "로컬 모델도 함께 설치하시겠습니까?" in brains_html
            and brains_json.get("ok") is True
            and "groups" in brains_json
            and "now" in brains_json
            and hush_toggle.get("ok") is True
            and hush_toggle["matter"]["hush"] == 1
            and hush_untoggle["matter"]["hush"] == 0
        )
        checks.append(
            (
                "Phase 3B 두뇌 연결 센터(/brains · /api/brains · /api/matters/<id>/hush) HTTP/UI 검증",
                center_ui_ok,
                f"groups={len(brains_json.get('groups') or [])}, now={brains_json.get('now')}",
            )
        )

        # ── 5. Muse Glimmer 1.5 (30B) 선택형 온보딩 프리셋 & 디스크 여유 부족 가드(DISK_SPACE_INSUFFICIENT, 다운로드 0회) ──
        fetch_called = []

        def _forbid_fetch(*args, **kwargs):
            fetch_called.append((args, kwargs))
            raise AssertionError("network download must never execute when disk space is insufficient")

        # 32GB RAM, 9.4GB 여유 디스크 환경 시뮬레이션 (실제 다운로드 0건!)
        low_disk_scanner = BrainScanner(
            apple=lambda: {"available": True, "reason": "", "contextSize": 4096, "localeSupported": True},
            specs=lambda: (32.0, 9_400_000_000),
            ports={},
        )
        center_low = BrainCenter(low_disk_scanner, prefs_path=tmp / "prefs.json", fetch=_forbid_fetch)
        srv_low = MaruServer(ledger, matter_id="m:open", port=0, center=center_low)
        srv_low.start(background=True)
        try:
            op_low = _opener()
            op_low.open(srv_low.url, timeout=5).read()
            view_low = json.loads(op_low.open(f"{srv_low.base_url}/api/brains", timeout=5).read().decode("utf-8"))
            cat = {item["key"]: item for item in view_low.get("local_catalog") or []}
            muse = cat.get("muse-glimmer-1.5-30b") or {}
            qwen = cat.get("qwen3.5-4b") or {}
            gemma = cat.get("gemma-4-e2b") or {}

            # Muse Glimmer 1.5 (필요 22GB > 현재 9.4GB) prepare 요청 -> DISK_SPACE_INSUFFICIENT 구조화 거절
            csrf_low = {"X-Kordel-CSRF": srv_low.csrf_token, "Content-Type": "application/json"}
            with op_low.open(
                urllib.request.Request(
                    f"{srv_low.base_url}/api/brains/prepare",
                    data=json.dumps({"model": "muse-glimmer-1.5-30b"}).encode("utf-8"),
                    headers=csrf_low,
                    method="POST",
                ),
                timeout=5,
            ) as prep_r:
                prep_res = json.loads(prep_r.read().decode("utf-8"))
        finally:
            srv_low.stop()

        muse_ok = (
            len(CATALOG) >= 3
            and set(cat.keys()) >= {"muse-glimmer-1.5-30b", "qwen3.5-4b", "gemma-4-e2b"}
            and muse.get("license") == "Apache-2.0"
            and muse.get("min_ram_gb") == 32
            and muse.get("full_tools") is True
            and muse.get("recommended") is True
            and muse.get("disk_ok") is False
            and "남은 저장공간 부족" in str(muse.get("disk_warning") or "")
            and qwen.get("disk_ok") is True
            and gemma.get("disk_ok") is True
            and view_low.get("system", {}).get("ram_gb") == 32.0
            and prep_res.get("ok") is False
            and prep_res.get("code") == "DISK_SPACE_INSUFFICIENT"
            and len(fetch_called) == 0
        )
        checks.append(
            (
                "Phase 3B Muse Glimmer 1.5 (30B) 3단 프리셋 카탈로그 & 디스크 부족 가드(DISK_SPACE_INSUFFICIENT, 다운로드 0건)",
                muse_ok,
                f"presets={list(cat.keys())}, muse_warn={muse.get('disk_warning')!r}, code={prep_res.get('code')}, downloads={len(fetch_called)}",
            )
        )

    passed = sum(1 for _, ok, _ in checks if ok)
    return {
        "suite": "13. Phase 3B 4계층 무설치 두뇌(apple-llm) · 비밀 서랍 봉합 · Muse Glimmer 1.5 가드",
        "passed": passed,
        "total": len(checks),
        "checks": checks,
    }


if __name__ == "__main__":
    r = run_suite_13()
    print(json.dumps(r, ensure_ascii=False, indent=2))
    raise SystemExit(0 if r["passed"] == r["total"] else 1)
