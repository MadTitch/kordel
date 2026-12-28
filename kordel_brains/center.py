"""두뇌 연결 센터. 화면(brains.html)이 부르는 창구이고, 앱 전체가 함께 쓰는 라우터의 부품을 한 벌만 갖는다.

화면은 `view()`가 준 것을 그대로 그리고, 단추는 모두 `act()` 하나로 들어온다.
오래 걸리는 일(로그인 창, 모델 받기)은 뒤에서 돌고 화면은 `jobs`로 진행을 본다.
"""

from __future__ import annotations

import json
import subprocess
import threading
import time
from dataclasses import dataclass, replace
from pathlib import Path
from typing import Any, Callable

from sallim_os.ledger import Ledger
from sallim_os.multi_brain import DEFAULT_PACING, SubscriptionQuotaPacer, normalize_provider

from .apple import SETTINGS_URL, UPDATE_URL
from .cloud import PROVIDERS
from .engine import CATALOG, ModelCard, catalog_view, download
from .net import CancelToken, NetError
from .oauth import OAuthError
from .router import PREFS_PATH, BrainRouter, Prefs, Slot
from .scan import BrainScanner, Scan
from .vault import Vault, VaultError

OFFLINE = Slot("offline", 0, "모델 없이 쓰기", "device", "free", True, "찾기·상시 레시피·출고·도장은 두뇌가 하나도 없어도 됩니다.")
SUBSCRIPTION_PROVIDERS = (
    {
        "id": "claude",
        "name": "Claude",
        "plan": "Claude Pro · Max",
        "slot_ids": ("claude",),
        "oauth_provider": "",
        "api_provider": "anthropic",
        "connect_label": "로그인",
        "cli_cmd": "npm i -g @anthropic-ai/claude-code && claude login",
    },
    {
        "id": "chatgpt",
        "name": "ChatGPT / GPT",
        "plan": "ChatGPT Plus · Pro",
        "slot_ids": ("chatgpt", "codex"),
        "oauth_provider": "chatgpt",
        "api_provider": "openai",
        "connect_label": "ChatGPT로 로그인",
        "cli_cmd": "npm i -g @openai/codex && codex login",
    },
    {
        "id": "gemini",
        "name": "Gemini",
        "plan": "Google AI Pro · Ultra",
        "slot_ids": ("gemini",),
        "oauth_provider": "",
        "api_provider": "google",
        "connect_label": "Google 계정 연결",
        "cli_cmd": "npm i -g @google/gemini-cli && gemini",
    },
    {
        "id": "grok",
        "name": "Grok",
        "plan": "SuperGrok · X Premium+",
        "slot_ids": ("grok",),
        "oauth_provider": "",
        "api_provider": "xai",
        "connect_label": "Grok 계정 연결",
        "cli_cmd": "npm i -g @xai/grok-cli && grok login",
    },
)
GROUPS = (
    ("cli", "구독 연결", "연결된 구독들을 자동으로 번갈아 쓰며, 한도가 차면 다음 AI가 이어받습니다", ("claude", "codex", "gemini", "grok")),
    ("device", "이 맥의 무료 AI", "인터넷 없이 작동 · 비밀 문서 전용", ("apple", "local")),
    ("cloud", "API 키 직접 연결", "키와 로그인 정보는 macOS 키체인에만 저장합니다", tuple(PROVIDERS)),
    ("zero", "", "", ("offline",)),
)
COST = {"free": "무료", "plan": "구독 포함", "metered": "API 키"}


@dataclass
class Job:
    state: str = "running"  # running | done | failed | cancelled
    message: str = ""
    done: int = 0
    total: int = 0
    cancel: CancelToken | None = None

    def view(self) -> dict[str, Any]:
        return {"state": self.state, "message": self.message, "done": self.done, "total": self.total}


class CenterError(Exception):
    def __init__(self, message: str, *, code: str = "", extra: dict[str, Any] | None = None) -> None:
        super().__init__(message)
        self.message = message
        self.code = code
        self.extra = dict(extra or {})


class BrainCenter:
    def __init__(self, scanner: BrainScanner | None = None, *, prefs_path: Path = PREFS_PATH, open_url: Callable[[str], None] | None = None, fetch: Callable[..., Path] = download) -> None:
        self.prefs_path = prefs_path
        self.scanner = scanner or BrainScanner(Vault(), prefs=self.prefs)
        self._open = open_url or (lambda u: subprocess.run(["/usr/bin/open", u], check=False, timeout=10))  # type: ignore[func-returns-value]
        self._fetch = fetch
        self._jobs: dict[str, Job] = {}
        self._rest: dict[str, float] = {}  # 한도에 걸린 두뇌. 라우터를 새로 만들어도 이어진다
        self._lock = threading.Lock()
        self._pacing: dict[str, dict[str, float]] = {
            p: {"remaining_pct": rem, "reset_in_days": days} for p, (rem, days) in DEFAULT_PACING.items()
        }
        self._load_pacing_from_prefs()

    def _load_pacing_from_prefs(self) -> None:
        try:
            raw = json.loads(self.prefs_path.read_text(encoding="utf-8"))
            saved = raw.get("pacing") if isinstance(raw, dict) else None
            if isinstance(saved, dict):
                for p, rec in saved.items():
                    key = normalize_provider(p)
                    if key in self._pacing and isinstance(rec, dict):
                        self._pacing[key] = {
                            "remaining_pct": max(0.0, min(100.0, float(rec.get("remaining_pct", self._pacing[key]["remaining_pct"])))),
                            "reset_in_days": max(0.25, float(rec.get("reset_in_days", self._pacing[key]["reset_in_days"]))),
                        }
        except Exception:
            pass

    def _save_pacing_to_prefs(self) -> None:
        try:
            self.prefs_path.parent.mkdir(parents=True, exist_ok=True)
            data = json.loads(self.prefs_path.read_text(encoding="utf-8")) if self.prefs_path.exists() else {}
            if not isinstance(data, dict):
                data = {}
            data["pacing"] = self._pacing
            self.prefs_path.write_text(json.dumps(data, ensure_ascii=False), encoding="utf-8")
        except Exception:
            pass

    def pacing_snapshot(self) -> dict[str, dict[str, Any]]:
        out: dict[str, dict[str, Any]] = {}
        for p, rec in self._pacing.items():
            rem = round(float(rec["remaining_pct"]), 1)
            days = round(float(rec["reset_in_days"]), 2)
            out[p] = {
                "provider": p,
                "remaining_pct": rem,
                "reset_in_days": days,
                "pacing_score": round(SubscriptionQuotaPacer.compute_score(rem, days), 2),
            }
        return out

    def prefs(self) -> Prefs:
        return Prefs.load(self.prefs_path)

    def router(self, ledger: Ledger) -> BrainRouter:
        return BrainRouter(ledger, self.scanner.slots, prefs=self.prefs, resting=self._rest)

    # ── 화면 ──

    @staticmethod
    def page(csrf: str) -> bytes:
        return Path(__file__).with_name("brains.html").read_text(encoding="utf-8").replace("__CSRF__", csrf).encode()

    def view(self, budget: float = 0.2) -> dict[str, Any]:
        sc = self.scanner.scan(budget)
        pr = self.prefs()
        ram_gb, free_bytes = self.scanner._specs()
        by = {s.id: s for s in [*sc.slots, OFFLINE]}
        return {
            "ok": True,
            "scan_ms": round(sc.ms, 1),
            "waiting": list(sc.waiting),
            "system": {
                "ram_gb": round(ram_gb, 1),
                "free_disk_gb": round(free_bytes / 1e9, 1),
                "free_disk_bytes": int(free_bytes),
            },
            "local_catalog": catalog_view(ram_gb, free_bytes, self.scanner.models_dir),
            "prefs": {"default": pr.default, "device_only": pr.device_only, "metered_ok": list(pr.metered_ok)},
            "now": self._now(sc, pr),
            "pacing": self.pacing_snapshot(),
            "subscriptions": self._subscriptions(by, pr),
            "groups": [{"id": g, "title": t, "sub": sub, "cards": cards} for g, t, sub, ids in GROUPS if (cards := [self._card(by[i], pr) for i in ids if i in by and self._worth(by[i], pr)])],
            "jobs": {k: j.view() for k, j in self._jobs.items()},
            "welcome": pr == Prefs() and not self.prefs_path.exists(),
        }

    def _subscriptions(self, by: dict[str, Slot], pr: Prefs) -> list[dict[str, Any]]:
        """4대 구독(Claude · ChatGPT/GPT · Gemini · Grok) 상시 노출 요약."""
        rows: list[dict[str, Any]] = []
        for meta in SUBSCRIPTION_PROVIDERS:
            linked_slot: Slot | None = None
            for sid in meta["slot_ids"]:
                cand = by.get(sid)
                if cand is not None and cand.ready:
                    linked_slot = cand
                    break
            api_slot = by.get(meta["api_provider"])
            api_ready = bool(api_slot and api_slot.ready)
            connected = linked_slot is not None or api_ready
            active_id = linked_slot.id if linked_slot is not None else (api_slot.id if api_ready and api_slot else meta["slot_ids"][0])
            via = "subscription" if linked_slot is not None else ("api_key" if api_ready else "none")
            pkey = normalize_provider(meta["id"]) or meta["id"]
            pinfo = self.pacing_snapshot().get(pkey, {"remaining_pct": 80.0, "reset_in_days": 3.0, "pacing_score": 26.7})
            rows.append(
                {
                    "id": meta["id"],
                    "pacing_key": pkey,
                    "name": meta["name"],
                    "plan": meta["plan"],
                    "connected": connected,
                    "via": via,
                    "active_slot_id": active_id,
                    "default": active_id == pr.default or meta["id"] == pr.default,
                    "oauth_provider": meta["oauth_provider"],
                    "api_provider": meta["api_provider"],
                    "connect_label": meta["connect_label"],
                    "cli_cmd": meta["cli_cmd"],
                    "remaining_pct": pinfo["remaining_pct"],
                    "reset_in_days": pinfo["reset_in_days"],
                    "pacing_score": pinfo["pacing_score"],
                }
            )
        return rows

    @staticmethod
    def _worth(s: Slot, pr: Prefs) -> bool:
        """4대 구독(Claude·Codex·Gemini·Grok)과 로컬·클라우드 카드 모두 노출한다."""
        return True

    def _card(self, s: Slot, pr: Prefs) -> dict[str, Any]:
        resting = self._rest.get(s.id, 0) > time.monotonic()
        return {
            "id": s.id, "title": s.title, "ready": s.ready, "where": s.where, "cost": COST[s.cost], "metered": s.cost == "metered",
            "allowed": s.id in pr.metered_ok, "default": s.id == pr.default, "action": s.action,
            "why": "한도나 로그인 문제로 잠시 쉬고 있습니다. 10분 안에 다시 써 봅니다." if s.ready and resting else s.why,
        }

    @staticmethod
    def _now(sc: Scan, pr: Prefs) -> dict[str, Any]:
        """맨 위 한 줄: 지금 묻는다면 누가 답하는가. 라우터와 같은 규칙을 써서 화면과 실제가 어긋나지 않는다."""
        from .router import plan

        def first(hush: bool) -> str:
            order = plan(sc.slots, hush=hush, prefs=pr).order
            return order[0].title if order else ""  # 빈 글자는 '모델 없이'

        return {"open": first(False), "hush": first(True)}

    # ── 단추 ──

    def act(self, name: str, body: dict[str, Any]) -> dict[str, Any]:
        fn = {
            "default": self._set_default, "allow": self._allow, "device-only": self._device_only, "connect": self._connect, "disconnect": self._disconnect,
            "prepare": self._prepare, "remove": self._remove, "cancel": self._cancel, "settings": self._settings, "pacing": self._set_pacing,
        }.get(name)
        if fn is None:
            return {"ok": False, "error": "모르는 동작입니다."}
        try:
            return {"ok": True, **(fn(body) or {})}
        except CenterError as exc:
            out: dict[str, Any] = {"ok": False, "error": exc.message}
            if exc.code:
                out["code"] = exc.code
            if exc.extra:
                out.update(exc.extra)
            return out
        except (VaultError, OAuthError, NetError) as exc:
            return {"ok": False, "code": getattr(exc, "code", "") or getattr(exc, "kind", ""), "error": getattr(exc, "message", "") or str(exc)}

    def _set_default(self, b: dict[str, Any]) -> None:
        want = str(b.get("id") or "auto")
        if want not in ("auto", "offline", "apple", "local", *PROVIDERS, "claude", "codex", "gemini", "grok"):
            raise CenterError("모르는 두뇌입니다.")
        replace(self.prefs(), default=want).save(self.prefs_path)

    def _set_pacing(self, b: dict[str, Any]) -> dict[str, Any]:
        prov = normalize_provider(str(b.get("provider") or b.get("id") or ""))
        if prov not in self._pacing:
            raise CenterError("지원하지 않는 구독입니다.")
        cur = self._pacing[prov]
        rem = max(0.0, min(100.0, float(b.get("remaining_pct", cur["remaining_pct"]))))
        days = max(0.25, float(b.get("reset_in_days", cur["reset_in_days"])))
        self._pacing[prov] = {"remaining_pct": rem, "reset_in_days": days}
        self._save_pacing_to_prefs()
        return {"pacing": self.pacing_snapshot()[prov], "message": "사용량과 초기화 주기를 반영했습니다."}

    def _allow(self, b: dict[str, Any]) -> None:
        pid, pr = self._provider(b), self.prefs()
        ok = [x for x in pr.metered_ok if x != pid] + ([pid] if b.get("on") else [])
        replace(pr, metered_ok=tuple(ok)).save(self.prefs_path)

    def _device_only(self, b: dict[str, Any]) -> None:
        replace(self.prefs(), device_only=bool(b.get("on"))).save(self.prefs_path)

    def _connect(self, b: dict[str, Any]) -> None:
        pid = self._provider(b)
        link = self.scanner.links[pid]

        def work(job: Job) -> None:
            got = link.connect(cancel=job.cancel)
            if not got.get("ok"):
                raise CenterError(str(got.get("message") or "연결하지 못했습니다."))
            self._rest.pop(pid, None)
            job.message = "연결했습니다." + (f" {got['model']}로 답합니다." if got.get("model") else "")

        self._start(f"connect:{pid}", "브라우저에서 이어서 진행해 주세요." if PROVIDERS[pid].oauth else "열린 창에 키를 붙여 넣어 주세요.", work)

    def _disconnect(self, b: dict[str, Any]) -> dict[str, Any]:
        pid, pr = self._provider(b), self.prefs()
        got = self.scanner.links[pid].disconnect()
        replace(pr, default="auto" if pr.default == pid else pr.default, metered_ok=tuple(x for x in pr.metered_ok if x != pid)).save(self.prefs_path)
        self._jobs.pop(f"connect:{pid}", None)
        return {"message": got.get("message") or "연결을 끊었습니다."}

    def _prepare(self, b: dict[str, Any]) -> None:
        want_key = str(b.get("model") or "")
        card = next((c for c in CATALOG if c.key == want_key), None) if want_key else None
        if card is None:
            sc = self.scanner.scan(0.2)
            card = sc.recommend.get("pick") or sc.recommend.get("ram_pick")
        if not isinstance(card, ModelCard):
            raise CenterError("이 맥에 맞는 로컬 모델을 찾을 수 없습니다.")

        ram_gb, free_bytes = self.scanner._specs()
        if free_bytes < card.required_disk_bytes:
            free_gb = round(free_bytes / 1e9, 1)
            need_gb = round(card.required_disk_bytes / 1e9, 1)
            raise CenterError(
                f"남은 저장공간 부족 (현재 {free_gb:.1f}GB / 필요 {need_gb:.0f}GB)",
                code="DISK_SPACE_INSUFFICIENT",
                extra={
                    "model": card.key,
                    "free_disk_gb": free_gb,
                    "required_disk_gb": need_gb,
                    "ram_gb": round(ram_gb, 1),
                },
            )

        def work(job: Job) -> None:
            def tick(have: int, total: int) -> None:
                job.done, job.total = have, total

            self._fetch(card, self.scanner.models_dir, on_progress=tick, cancel=job.cancel)
            job.message = f"{card.title} 준비가 끝났습니다. 인터넷 없이도 답할 수 있습니다."

        self._start("prepare", f"{card.title} 모델을 받고 있습니다. 이 창을 닫아도 계속 받습니다.", work)

    def _remove(self, b: dict[str, Any]) -> dict[str, Any]:
        """앱이 받은 모델 파일만 지운다. 사용자가 Ollama 등에 받아 둔 것은 건드리지 않는다."""
        self.scanner.pool.close()
        freed = 0
        for c in CATALOG:
            for f in (self.scanner.models_dir / c.file, self.scanner.models_dir / f"{c.file}.part"):
                if f.is_file():
                    freed += f.stat().st_size
                    f.unlink()
        self._jobs.pop("prepare", None)
        return {"message": f"모델을 지워 {freed / 1e9:.1f}GB를 비웠습니다."}

    def _cancel(self, b: dict[str, Any]) -> None:
        job = self._jobs.get(str(b.get("job") or ""))
        if job is not None and job.cancel is not None:
            job.cancel.cancel("취소했습니다.")

    def _settings(self, b: dict[str, Any]) -> None:
        url = str(b.get("url") or "")
        if url not in (SETTINGS_URL, UPDATE_URL):  # 화면이 보낸 주소를 그대로 열지 않는다
            raise CenterError("열 수 없는 주소입니다.")
        self._open(url)

    # ── 안쪽 ──

    @staticmethod
    def _provider(b: dict[str, Any]) -> str:
        pid = str(b.get("id") or "")
        if pid not in PROVIDERS:
            raise CenterError("모르는 계정입니다.")
        return pid

    def _start(self, key: str, message: str, work: Callable[[Job], None]) -> None:
        with self._lock:
            old = self._jobs.get(key)
            if old is not None and old.state == "running":
                return
            job = self._jobs[key] = Job(message=message, cancel=CancelToken())

        def run() -> None:
            try:
                work(job)
                job.state = "done"
            except (CenterError, VaultError, OAuthError, NetError) as exc:
                code = getattr(exc, "code", "") or getattr(exc, "kind", "")
                job.state = "cancelled" if code == "cancelled" or (job.cancel and job.cancel.cancelled) else "failed"
                job.message = getattr(exc, "message", "") or str(exc)
            except Exception as exc:  # 화면이 '진행 중'에 멈춰 있지 않게 한다
                job.state, job.message = "failed", f"예상하지 못한 문제로 멈췄습니다({type(exc).__name__})."

        threading.Thread(target=run, name=f"kordel-{key}", daemon=True).start()

    def close(self) -> None:
        for j in self._jobs.values():
            if j.cancel is not None:
                j.cancel.cancel("앱을 닫았습니다.")
        self.scanner.close()
