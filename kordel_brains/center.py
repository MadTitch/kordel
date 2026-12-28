"""두뇌 연결 센터. 화면(brains.html)이 부르는 창구이고, 앱 전체가 함께 쓰는 라우터의 부품을 한 벌만 갖는다.

화면은 `view()`가 준 것을 그대로 그리고, 단추는 모두 `act()` 하나로 들어온다.
오래 걸리는 일(로그인 창, 모델 받기)은 뒤에서 돌고 화면은 `jobs`로 진행을 본다.
"""

from __future__ import annotations

import subprocess
import threading
import time
from dataclasses import dataclass, replace
from pathlib import Path
from typing import Any, Callable

from sallim_os.ledger import Ledger

from .apple import SETTINGS_URL, UPDATE_URL
from .cloud import PROVIDERS
from .engine import CATALOG, ModelCard, catalog_view, download
from .net import CancelToken, NetError
from .oauth import OAuthError
from .router import PREFS_PATH, BrainRouter, Prefs, Slot
from .scan import BrainScanner, Scan
from .vault import Vault, VaultError

OFFLINE = Slot("offline", 0, "모델 없이 쓰기", "device", "free", True, "찾기·상시 레시피·출고·도장은 두뇌가 하나도 없어도 됩니다.")
GROUPS = (
    ("device", "이 맥에서", "무료 · 인터넷 없이 됨 · 비밀 서랍은 여기서만 처리합니다", ("apple", "local")),
    ("cloud", "계정 연결", "키와 로그인 정보는 macOS 키체인에만 저장합니다", tuple(PROVIDERS)),
    ("cli", "이미 쓰고 있는 구독", "터미널 도구를 설치해 둔 사람만 해당합니다", ("claude", "codex")),
    ("zero", "", "", ("offline",)),
)
COST = {"free": "무료", "plan": "요금제에 포함", "metered": "쓴 만큼 요금"}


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
            "groups": [{"id": g, "title": t, "sub": sub, "cards": cards} for g, t, sub, ids in GROUPS if (cards := [self._card(by[i], pr) for i in ids if i in by and self._worth(by[i], pr)])],
            "jobs": {k: j.view() for k, j in self._jobs.items()},
            "welcome": pr == Prefs() and not self.prefs_path.exists(),
        }

    @staticmethod
    def _worth(s: Slot, pr: Prefs) -> bool:
        """설치하지 않은 CLI는 보여 주지 않는다. 터미널을 모르는 사람에게는 할 일이 하나 더 있는 것처럼 보인다."""
        return s.tier != 4 or s.ready or s.id == pr.default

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
            "prepare": self._prepare, "remove": self._remove, "cancel": self._cancel, "settings": self._settings,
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
        if want not in ("auto", "offline", "apple", "local", *PROVIDERS, "claude", "codex"):
            raise CenterError("모르는 두뇌입니다.")
        replace(self.prefs(), default=want).save(self.prefs_path)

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
