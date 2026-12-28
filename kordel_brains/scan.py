"""이 맥에서 쓸 수 있는 두뇌를 0.2초 안에 찾는다.

화면은 `scan(budget=0.2)`로 부른다. 늦는 항목은 '확인 중'으로 먼저 보여 주고, 결과는 뒤에서 마저 받아 다음 조회에 싣는다.
라우터는 `slots()`로 부른다. 글을 어디로 보낼지 정하는 일이라 끝까지 확인한다.

여기서 하는 일은 상태 묻기뿐이다. CLI를 실행하지 않고, 자격증명 값을 꺼내지 않고, 바깥 네트워크에 나가지 않는다.
"""

from __future__ import annotations

import os
import shutil
import threading
import time
from concurrent.futures import Future, ThreadPoolExecutor, wait
from dataclasses import dataclass, field, replace
from pathlib import Path
from typing import Any, Callable

from .apple import REASONS, AppleFoundationBrain, apple_status
from .cli import TITLES, SubscriptionCli, find_cli
from .cloud import PROVIDERS, CloudLink, KeychainCloudBrainAdapter
from .engine import CATALOG, MODELS_DIR, EnginePool, ModelCard, engine_binary, recommend
from .local import PORTS, Attestation, LocalModel, LocalOpenModelAdapter, Runtime, attest, scan_runtimes
from .router import Prefs, Slot
from .vault import Vault, VaultError

MIN_CTX = 8192  # 이보다 작으면 도구 설명과 문서가 함께 들어가지 않는다
# 도구 호출을 할 줄 아는 계열만 자동으로 고른다. 사용자는 다른 모델도 직접 고를 수 있다.
_FAMILIES = ("qwen3.5", "qwen4", "qwen3", "gemma-4", "gemma4", "gpt-oss", "ministral", "mistral", "llama3", "llama-3", "granite")


@dataclass(frozen=True)
class Scan:
    slots: list[Slot]
    ms: float
    waiting: tuple[str, ...] = ()  # 아직 답이 오지 않은 항목
    recommend: dict[str, Any] = field(default_factory=dict)


@dataclass
class _Local:
    """켜 둔 로컬 서버에서 고른 것."""

    runtime: Runtime | None = None
    model: LocalModel | None = None
    att: Attestation | None = None
    why: str = ""


def machine() -> tuple[float, int]:
    """메모리(GB)와 빈 저장 공간(바이트)."""
    ram = os.sysconf("SC_PAGE_SIZE") * os.sysconf("SC_PHYS_PAGES") / 2**30
    return ram, shutil.disk_usage(Path.home()).free


def pick_model(rts: list[Runtime], want: str, ram_gb: float) -> tuple[Runtime, LocalModel] | None:
    room = ram_gb * 2**30 * 0.6
    all_ = [(r, m) for r in rts if r.usable for m in r.models if not m.remote and m.size <= room and not (m.ctx and m.ctx < MIN_CTX)]
    if want:
        return next((x for x in all_ if x[1].id == want), None)

    def rank(x: tuple[Runtime, LocalModel]) -> tuple[int, int]:
        name = x[1].id.lower()
        return next((i for i, f in enumerate(_FAMILIES) if f in name), len(_FAMILIES)), -x[1].size

    return min(all_, key=rank, default=None)


class BrainScanner:
    def __init__(self, vault: Vault | None = None, *, pool: EnginePool | None = None, prefs: Callable[[], Prefs] = Prefs.load, models_dir: Path = MODELS_DIR, ports: dict[int, str] | None = None, apple: Callable[[], dict[str, Any]] = apple_status, find: Callable[[str], Path | None] = find_cli, links: dict[str, CloudLink] | None = None, attestor: Any = attest, specs: Callable[[], tuple[float, int]] = machine) -> None:
        self.vault = vault or Vault()
        self.pool = pool or EnginePool()
        self.prefs, self.models_dir, self.ports = prefs, models_dir, ports or PORTS
        self._apple, self._find, self._attest, self._specs = apple, find, attestor, specs
        self.links = links or {p.id: CloudLink(p, self.vault) for p in PROVIDERS.values()}
        self._ex = ThreadPoolExecutor(8, thread_name_prefix="kordel-scan")
        self._lock = threading.Lock()
        self._going: dict[str, Future[Any]] = {}
        self._known: dict[str, Any] = {}

    # ── 부르는 쪽 ──

    def scan(self, budget: float | None = 0.2) -> Scan:
        t0 = time.perf_counter()
        jobs = {k: self._start(k, f) for k, f in {"apple": self._apple, "local": self._local, "vault": self._labels, "cli": self._clis}.items()}
        # 끝난 것부터 카드를 만들 시간을 조금 남긴다
        done, late = wait(jobs.values(), timeout=None if budget is None else max(0.01, budget - (time.perf_counter() - t0) - 0.01))
        got = dict(self._known)  # 늦는 항목은 지난번에 본 것을 쓴다
        for k, f in jobs.items():
            if f in done:
                got[k] = f.result() if f.exception() is None else None
        waiting = tuple(k for k, f in jobs.items() if f in late)
        ram, free = self._specs()
        status = got.get("apple") or {}
        rec = recommend(ram, free, apple_ready=bool(status.get("available")))
        slots = [self._apple_slot(got, "apple" in waiting), self._local_slot(got, "local" in waiting, rec), *self._cloud_slots(got, "vault" in waiting), *self._cli_slots(got)]
        return Scan(slots, (time.perf_counter() - t0) * 1000, waiting, rec)

    def slots(self) -> list[Slot]:
        return self.scan(budget=None).slots

    # ── 알아보기(서로 독립) ──

    def _start(self, key: str, fn: Callable[[], Any]) -> Future[Any]:
        """앞선 확인이 아직 돌고 있으면 새로 시작하지 않고 그 결과를 함께 기다린다."""
        with self._lock:
            f = self._going.get(key)
            if f is None or f.done():
                f = self._going[key] = self._ex.submit(fn)
                f.add_done_callback(lambda x: self._known.__setitem__(key, x.result()) if x.exception() is None else None)
            return f

    def _labels(self) -> dict[str, dict[str, Any]] | str:
        try:
            return {i["account"]: i.get("meta") or {} for i in self.vault.items()}
        except VaultError as exc:
            return exc.message

    def _clis(self) -> dict[str, Path | None]:
        return {n: self._find(n) for n in TITLES}

    def _local(self) -> _Local:
        rts = scan_runtimes(self.ports)
        if not rts:
            return _Local()
        ram, _ = self._specs()
        got = pick_model(rts, self.prefs().local_model, ram)
        if got is None:
            r = rts[0]
            if r.needs_key:
                why = f"{r.port}번 포트의 로컬 서버가 열쇠를 요구합니다."
            elif any(m.remote for m in r.models):
                why = "켜져 있는 Ollama에는 글을 밖으로 보내는 클라우드 모델만 있습니다."
            elif any(m.ctx and m.ctx < MIN_CTX for m in r.models):
                why = "켜져 있는 로컬 서버의 문맥이 작습니다. 8,192토큰 이상으로 켜 주세요."
            else:
                why = "켜져 있는 로컬 서버에 쓸 수 있는 모델이 없습니다."
            return _Local(r, why=why)
        return _Local(got[0], got[1], self._attest(got[0], got[1]))

    def ready_card(self) -> ModelCard | None:
        """앱이 받아 둔 모델. 크기까지 맞아야 받은 것으로 친다(해시는 받을 때 확인했다)."""
        for c in CATALOG:
            f = self.models_dir / c.file
            if f.is_file() and f.stat().st_size == c.size:
                return c
        return None

    # ── 카드 만들기 ──

    def _apple_slot(self, got: dict[str, Any], waiting: bool) -> Slot:
        st = got.get("apple")
        base = Slot("apple", 1, "이 맥의 내장 모델", "device", "free", False)
        if not st:
            return replace(base, why="확인하고 있습니다." if waiting else REASONS["unknown"]["title"])
        r = REASONS.get("" if st.get("available") else st.get("reason") or "unknown") or REASONS["unknown"]
        act = {"kind": "settings", **r["action"]} if r["action"] else None
        return replace(base, ready=bool(st.get("available")), why=r["body"] if st.get("available") else f"{r['title']}. {r['body']}", action=act, make=AppleFoundationBrain)

    def _local_slot(self, got: dict[str, Any], waiting: bool, rec: dict[str, Any]) -> Slot:
        base = Slot("local", 2, "로컬 모델", "device", "free", False)
        card = self.ready_card()
        if card is not None and engine_binary() is not None:
            path = self.models_dir / card.file

            def own() -> LocalOpenModelAdapter:
                e = self.pool.get(path, parallel=1, ctx=8192) if card.guided else self.pool.get(path)
                return LocalOpenModelAdapter(e.runtime(), e.model(), engine=e, guided=card.guided)

            return replace(base, title=f"로컬 모델 · {card.title}", ready=True, why="Kordel이 바깥 연결을 막고 직접 돌립니다. 인터넷이 없어도 됩니다.", action={"kind": "remove", "label": "모델 지우기"}, make=own)
        lo: _Local | None = got.get("local")
        prepare, idle = None, rec["why"]
        if engine_binary() is None:
            idle = "이 앱에는 로컬 엔진이 들어 있지 않습니다. Ollama나 LM Studio를 켜 두면 여기서 바로 잡습니다."
        elif rec["pick"] is not None:
            prepare = {"kind": "prepare", "label": f"받기 ({rec['pick'].size / 1e9:.1f}GB)"}
            base = replace(base, title=f"로컬 모델 · {rec['pick'].title}")
        if lo is None:
            return replace(base, why="확인하고 있습니다." if waiting else "로컬 서버를 확인하지 못했습니다.", action=prepare)
        if lo.model is not None and lo.runtime is not None and lo.att is not None:
            rt, m, att = lo.runtime, lo.model, lo.att
            name = {"ollama": "Ollama", "mlx": "MLX", "llama-server": "llama-server", "lmstudio": "LM Studio"}.get(rt.kind, "로컬 서버")
            short = Path(m.id).name.removesuffix(".gguf")
            ctx = min(m.ctx, 32768) if m.ctx else 16384
            return replace(base, title=f"로컬 모델 · {short} ({name})", where="device" if att.on_device else "unknown", ready=att.on_device, why=att.why, action=None if att.on_device else prepare, make=lambda: LocalOpenModelAdapter(rt, m, num_ctx=ctx, guided=not att.tools))
        return replace(base, why=lo.why or idle, action=prepare)

    def _cloud_slots(self, got: dict[str, Any], waiting: bool) -> list[Slot]:
        labels = got.get("vault")
        out = []
        for p in PROVIDERS.values():
            cost = "plan" if p.id == "chatgpt" else "metered"
            s = Slot(p.id, 3, p.title, "remote", cost, False, p.help, {"kind": "connect", "label": "브라우저로 로그인" if p.oauth else "키 붙여 넣기"})
            if isinstance(labels, dict) and p.account in labels:
                meta = labels[p.account]
                off = {"kind": "disconnect", "label": "연결 끊기"}
                if meta.get("plan") is False:
                    s = replace(s, why="로그인은 됐지만 요금제 사용을 허락하지 않았습니다. 다시 연결해 허락해 주세요.")
                else:
                    who = f"키 끝자리 {meta['last4']}" if meta.get("last4") else meta.get("who") or "로그인됨"
                    link = self.links[p.id]
                    s = replace(s, ready=True, why=who, action=off, make=lambda link=link: KeychainCloudBrainAdapter(link))
            elif isinstance(labels, str):
                s = replace(s, why=f"키체인을 열지 못했습니다: {labels}", action=None)
            elif labels is None and waiting:
                s = replace(s, why="확인하고 있습니다.", action=None)
            out.append(s)
        return out

    def _cli_slots(self, got: dict[str, Any]) -> list[Slot]:
        found = got.get("cli") or {}
        out = []
        for n, title in TITLES.items():
            p = found.get(n)
            if p is None:
                out.append(Slot(n, 4, title, "remote", "plan", False, f"{n} CLI가 설치되어 있지 않습니다. 없어도 됩니다."))
            else:
                out.append(Slot(n, 4, title, "remote", "plan", True, "이미 설치된 CLI를 씁니다. 추가 요금은 없고, 로그인은 처음 쓸 때 확인합니다.", make=lambda n=n, p=p: SubscriptionCli(n, p)))
        return out

    def close(self) -> None:
        self._ex.shutdown(wait=False, cancel_futures=True)
        self.pool.close()
