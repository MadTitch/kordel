"""Phase 3F — Kordel Coding Workshop (Orca-Style Background Coding CLI Supervisor).

상주 집사 봇이 직접 셸을 치거나 원본 저장소/장부를 건드리지 않고,
격리된 Git Worktree(`kordel/worker-<id>`) + OS 커널 샌드박스(macOS `sandbox-exec` /
Linux `bwrap` 프로필) + 화이트리스트 환경변수 위에서 코딩 CLI 워커(Claude Code,
Codex, Scripted 로컬 에이전트)를 백그라운드 비동기 병렬 실행하고,
질문 카드(`worker_needs_you` ↔ `send_to_worker`), 실시간 SSE 이벤트,
R2/R3 본체 도장(Seal) + 17필드 JOB SHA-256 + 독립 증인 SQLite CAS + TOCTOU 방어 +
병합 충돌 자동 롤백(`git merge --abort`)으로 안전하게 병합·푸시·회수하는 감독기.

의존성: Python 3.9+ 표준 라이브러리 100% + 시스템 `git` (+ macOS `sandbox-exec`).
"""

from __future__ import annotations

import hashlib
import hmac
import json
import os
import queue
import re
import secrets
import shutil
import sqlite3
import subprocess
import sys
import threading
import time
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Callable, Dict, Iterable, Iterator, List, Optional, Sequence, Tuple


# =============================================================================
# 1. 상수 · 오류 카탈로그 · 17필드 JOB 규격
# =============================================================================

SEAL_TTL_SECONDS = 600  # 10분 만료

SSE_EVENT_TYPES = frozenset(
    {
        "worker_started",
        "worker_progress",
        "worker_needs_you",
        "worker_done",
        "worker_failed",
        "worktree_merged",
        "worktree_cleaned",
    }
)

JOB_FIELDS = (
    "id",
    "verb",
    "cls",
    "matter",
    "to",
    "via",
    "occ",
    "purpose",
    "carried",
    "text",
    "files",
    "at",
    "until",
    "amount",
    "again",
    "epoch",
    "salt",
)
assert len(JOB_FIELDS) == 17

WORKSHOP_ERROR_CATALOG: Dict[str, Dict[str, Any]] = {
    "WORKSHOP_REPO_FORBIDDEN": {
        "http_status": 403,
        "retryable": False,
        "summary": "시스템·보안·코델 장부 민감 경로(또는 그 상위/하위 경로)는 코딩 공방에 등록할 수 없습니다.",
    },
    "WORKSHOP_REPO_INVALID": {
        "http_status": 400,
        "retryable": False,
        "summary": "유효한 Git 저장소 최상위 디렉터리가 아닙니다.",
    },
    "WORKSHOP_REPO_NOT_FOUND": {
        "http_status": 404,
        "retryable": False,
        "summary": "등록된 저장소를 찾을 수 없습니다.",
    },
    "WORKSHOP_WORKER_NOT_FOUND": {
        "http_status": 404,
        "retryable": False,
        "summary": "해당 파견 워커(dispatch_id)를 찾을 수 없습니다.",
    },
    "WORKSHOP_WORKER_STATE_INVALID": {
        "http_status": 409,
        "retryable": False,
        "summary": "현재 워커 상태에서는 요청한 작업을 수행할 수 없습니다.",
    },
    "WORKSHOP_AGENT_UNAVAILABLE": {
        "http_status": 400,
        "retryable": False,
        "summary": "지원하지 않거나 실행 바이너리를 찾을 수 없는 코딩 에이전트입니다.",
    },
    "WORKSHOP_SANDBOX_UNAVAILABLE": {
        "http_status": 500,
        "retryable": False,
        "summary": "커널 샌드박스 런타임을 사용할 수 없습니다.",
    },
    "WORKSHOP_SEAL_REQUIRED": {
        "http_status": 403,
        "retryable": False,
        "summary": "본체 네이티브 도장(voice='seal') 승인이 필요합니다.",
    },
    "WORKSHOP_FACE_MISMATCH": {
        "http_status": 409,
        "retryable": False,
        "summary": "사람이 확인한 결재 카드 문구(face)가 실행 명세와 일치하지 않습니다.",
    },
    "WORKSHOP_SEAL_INVALID": {
        "http_status": 403,
        "retryable": False,
        "summary": "도장 서명(seal_proof)이 위조되었거나 유효하지 않습니다.",
    },
    "WORKSHOP_SEAL_EXPIRED": {
        "http_status": 403,
        "retryable": False,
        "summary": "도장 유효 시간(10분)이 만료되었습니다.",
    },
    "WORKSHOP_SEAL_ALREADY_USED": {
        "http_status": 409,
        "retryable": False,
        "summary": "이미 1회 사용된 도장 증명입니다.",
    },
    "WORKSHOP_WITNESS_DUPLICATE": {
        "http_status": 409,
        "retryable": False,
        "summary": "독립 증인(IndependentWorkshopWitness)이 이미 해당 슬롯을 선점했습니다.",
    },
    "WORKSHOP_HEAD_CHANGED": {
        "http_status": 409,
        "retryable": False,
        "summary": "도장 승인 시점과 현재 브랜치 HEAD SHA가 달라졌습니다(TOCTOU 차단).",
    },
    "WORKSHOP_DIRTY_WORKTREE": {
        "http_status": 409,
        "retryable": False,
        "summary": "원본 저장소 워킹트리에 커밋되지 않은 변경 사항이 있어 병합을 중단합니다.",
    },
    "WORKSHOP_MERGE_CONFLICT": {
        "http_status": 409,
        "retryable": False,
        "summary": "병합 충돌이 발생해 원본 브랜치를 git merge --abort로 원상 복구했습니다.",
    },
    "WORKSHOP_GIT_FAILED": {
        "http_status": 500,
        "retryable": False,
        "summary": "Git 명령 실행에 실패했습니다.",
    },
    "WORKSHOP_MCP_INVALID": {
        "http_status": 400,
        "retryable": False,
        "summary": "유효하지 않은 MCP 도구 호출입니다.",
    },
}


class WorkshopRefusal(Exception):
    """결정론적 거절 예외 (sallim_os.errors.DomainRefusal 호환 구조)."""

    def __init__(
        self,
        code: str,
        detail: str = "",
        *,
        details: Optional[Dict[str, Any]] = None,
    ) -> None:
        if code not in WORKSHOP_ERROR_CATALOG:
            raise ValueError(f"Unknown workshop refusal code: {code}")
        self.code = code
        self.detail = detail or WORKSHOP_ERROR_CATALOG[code]["summary"]
        self.details: Dict[str, Any] = dict(details or {})
        super().__init__(f"[{code}] {self.detail}")

    def to_dict(self) -> Dict[str, Any]:
        meta = WORKSHOP_ERROR_CATALOG[self.code]
        return {
            "error": self.code,
            "detail": self.detail,
            "http_status": meta["http_status"],
            "retryable": meta["retryable"],
            "details": dict(self.details),
        }


# =============================================================================
# 2. 화이트리스트 환경변수 & 커널 샌드박스 (macOS sandbox-exec / Linux bwrap)
# =============================================================================

SAFE_HOST_ENV_KEYS = frozenset(
    {
        "PATH",
        "LANG",
        "LC_ALL",
        "LC_CTYPE",
        "TERM",
        "USER",
        "LOGNAME",
        "SHELL",
        "TZ",
        "SSL_CERT_FILE",
        "SSL_CERT_DIR",
    }
)

FORBIDDEN_ENV_SUBSTRINGS = (
    "SECRET",
    "TOKEN",
    "PASSWORD",
    "PASSWD",
    "KEYCHAIN",
    "SALLIM_",
    "KORDEL_SEAL",
    "KORDEL_LEDGER",
    "KORDEL_MASTER",
    "KORDEL_WITNESS",
    "KORDEL_API",
    "AWS_",
    "PRIVATE_KEY",
    "AUTH_",
)

DEFAULT_SENSITIVE_SUBTREE_NAMES = (
    ".ssh",
    ".gnupg",
    ".orca",
    ".sallim",
    ".kordel",
    ".aws",
)

DEFAULT_SYSTEM_FORBIDDEN_ROOTS = (
    "/System",
    "/Library",
    "/usr",
    "/bin",
    "/sbin",
    "/etc",
    "/private/etc",
    "/var",
    "/private/var",
    "/Applications",
    "/Volumes",
    "/cores",
    "/dev",
)

_SAFE_ID_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_-]{0,63}$")
_SAFE_REF_RE = re.compile(r"^[A-Za-z0-9._/@^{}~-]{1,128}$")
_SAFE_REMOTE_RE = re.compile(r"^[A-Za-z0-9._-]{1,64}$")


def _validate_safe_id(value: str, label: str = "id") -> str:
    if not isinstance(value, str) or not _SAFE_ID_RE.match(value):
        raise WorkshopRefusal(
            "WORKSHOP_MCP_INVALID",
            f"invalid {label}: {value!r} (only [A-Za-z0-9_-] allowed)",
        )
    return value


def _validate_safe_ref(value: str, label: str = "ref") -> str:
    if (
        not isinstance(value, str)
        or not _SAFE_REF_RE.match(value)
        or value.startswith("-")
        or ".." in value
    ):
        raise WorkshopRefusal("WORKSHOP_MCP_INVALID", f"invalid git {label}: {value!r}")
    return value


def _validate_safe_remote(value: str) -> str:
    if not isinstance(value, str) or not _SAFE_REMOTE_RE.match(value) or value.startswith("-"):
        raise WorkshopRefusal("WORKSHOP_MCP_INVALID", f"invalid git remote: {value!r}")
    return value


def _is_forbidden_env_key(key: str) -> bool:
    upper = key.upper()
    if upper.startswith("KORDEL_WORKSHOP_"):
        return False
    if upper == "CODEX_HOME":
        return False
    for sub in FORBIDDEN_ENV_SUBSTRINGS:
        if sub in upper:
            return True
    return False


def build_whitelisted_worker_env(
    *,
    worker_id: str,
    dispatch_id: str,
    worktree_path: Path,
    worker_tmp_dir: Path,
    worker_home_dir: Path,
    extra_env: Optional[Dict[str, str]] = None,
    host_env: Optional[Dict[str, str]] = None,
) -> Dict[str, str]:
    """워커 전용 화이트리스트 환경변수 사전을 구성한다.

    부모 프로세스의 `KORDEL_*_SECRET`, `SALLIM_*`, 키체인 토큰, 장부 DB 경로 등은
    단 1바이트도 상속하지 않는다.
    """
    source = os.environ if host_env is None else host_env
    env: Dict[str, str] = {}

    for key in SAFE_HOST_ENV_KEYS:
        val = source.get(key)
        if val is not None:
            env[key] = val

    if "PATH" not in env or not env["PATH"]:
        env["PATH"] = "/usr/local/bin:/usr/bin:/bin:/usr/sbin:/sbin"
    if "LANG" not in env:
        env["LANG"] = "en_US.UTF-8"

    home_str = str(worker_home_dir.resolve())
    tmp_str = str(worker_tmp_dir.resolve())
    wt_str = str(worktree_path.resolve())

    env.update(
        {
            "HOME": home_str,
            "TMPDIR": tmp_str,
            "TMP": tmp_str,
            "TEMP": tmp_str,
            "XDG_CONFIG_HOME": str((worker_home_dir / ".config").resolve()),
            "XDG_CACHE_HOME": str((worker_home_dir / ".cache").resolve()),
            "XDG_DATA_HOME": str((worker_home_dir / ".local" / "share").resolve()),
            "PYTHONDONTWRITEBYTECODE": "1",
            "GIT_TERMINAL_PROMPT": "0",
            "GIT_CONFIG_NOSYSTEM": "1",
            "GIT_CONFIG_GLOBAL": "/dev/null",
            "GIT_CONFIG_COUNT": "1",
            "GIT_CONFIG_KEY_0": "gc.auto",
            "GIT_CONFIG_VALUE_0": "0",
            "GIT_AUTHOR_NAME": "Kordel Workshop Worker",
            "GIT_AUTHOR_EMAIL": "worker@kordel.local",
            "GIT_COMMITTER_NAME": "Kordel Workshop Worker",
            "GIT_COMMITTER_EMAIL": "worker@kordel.local",
            "KORDEL_WORKSHOP_WORKER_ID": worker_id,
            "KORDEL_WORKSHOP_DISPATCH_ID": dispatch_id,
            "KORDEL_WORKSHOP_WORKTREE": wt_str,
            "KORDEL_WORKSHOP_TMPDIR": tmp_str,
        }
    )

    if extra_env:
        for k, v in extra_env.items():
            if not isinstance(k, str) or _is_forbidden_env_key(k):
                continue
            env[k] = str(v)

    return env


def _sb_escape(path_str: str) -> str:
    return path_str.replace("\\", "\\\\").replace('"', '\\"')


def _path_is_equal_or_descendant(child: Path, parent: Path) -> bool:
    try:
        child.relative_to(parent)
        return True
    except ValueError:
        return False


def build_macos_seatbelt_profile(
    *,
    worktree_path: Path,
    worker_tmp_dir: Path,
    worker_home_dir: Path,
    worktree_git_dir: Path,
    repo_git_dir: Path,
    branch_name: str,
    forbidden_read_dirs: Sequence[Path] = (),
    deny_network: bool = False,
) -> str:
    """macOS `sandbox-exec` Seatbelt 프로필을 생성한다.

    - 기본 쓰기 전면 거부(`(deny file-write*)`).
    - 오직 할당된 `worktree_path`, 전용 `worker_tmp_dir`/`worker_home_dir`,
      해당 워크트리의 git 메타데이터(`worktrees/<id>`, `objects`, 자신의 브랜치 ref/log)만 쓰기 허용.
    - 원본 저장소 워킹트리, `refs/heads/main`, 다른 워커 브랜치, 코델 장부/외부 경로 쓰기 커널 차단.
    - 민감 디렉터리(`~/.ssh`, `~/.gnupg`, `~/.orca`, `~/.sallim`, `~/.kordel`, 장부 디렉터리) 읽기 차단.
    """
    wt_real = worktree_path.resolve()
    tmp_real = worker_tmp_dir.resolve()
    home_real = worker_home_dir.resolve()
    wt_git_real = worktree_git_dir.resolve()
    repo_git_real = repo_git_dir.resolve()
    objects_real = (repo_git_real / "objects").resolve()

    ref_file = (repo_git_real / "refs" / "heads" / branch_name).resolve()
    log_file = (repo_git_real / "logs" / "refs" / "heads" / branch_name).resolve()

    allowed_subpaths = [wt_real, tmp_real, home_real, wt_git_real, objects_real]

    deny_read_lines: List[str] = []
    seen_deny: set[str] = set()
    for raw_dir in forbidden_read_dirs:
        try:
            d = Path(raw_dir).expanduser().resolve()
        except OSError:
            continue
        # 만약 허용된 워킹 경로가 이 디렉터리 안에 있다면(예: 잘못된 상위 경로) 건너뜀
        if any(_path_is_equal_or_descendant(ap, d) for ap in allowed_subpaths):
            continue
        d_str = str(d)
        if d_str in seen_deny:
            continue
        seen_deny.add(d_str)
        deny_read_lines.append(f'    (subpath "{_sb_escape(d_str)}")')

    lines: List[str] = [
        "(version 1)",
        "(allow default)",
        "(deny file-write*)",
    ]
    if deny_network:
        lines.append("(deny network*)")
    if deny_read_lines:
        lines.append("(deny file-read-data")
        lines.extend(deny_read_lines)
        lines.append(")")

    lines.extend(
        [
            "(allow file-write*",
            f'    (subpath "{_sb_escape(str(wt_real))}")',
            f'    (subpath "{_sb_escape(str(tmp_real))}")',
            f'    (subpath "{_sb_escape(str(home_real))}")',
            f'    (subpath "{_sb_escape(str(wt_git_real))}")',
            f'    (subpath "{_sb_escape(str(objects_real))}")',
            f'    (literal "{_sb_escape(str(ref_file))}")',
            f'    (literal "{_sb_escape(str(ref_file) + ".lock")}")',
            f'    (literal "{_sb_escape(str(log_file))}")',
            f'    (literal "{_sb_escape(str(log_file) + ".lock")}")',
            '    (literal "/dev/null")',
            '    (literal "/dev/zero")',
            '    (literal "/dev/tty")',
            '    (literal "/dev/dtracehelper")',
            ")",
            "",
        ]
    )
    return "\n".join(lines)


def build_linux_bwrap_command(
    command: Sequence[str],
    *,
    worktree_path: Path,
    worker_tmp_dir: Path,
    worker_home_dir: Path,
    worktree_git_dir: Path,
    repo_git_dir: Path,
    branch_name: str,
    env: Dict[str, str],
    forbidden_read_dirs: Sequence[Path] = (),
    deny_network: bool = False,
    bwrap_bin: str = "bwrap",
) -> List[str]:
    """리눅스 단독 부팅(Kordel OS)용 `bubblewrap(bwrap)` 커널 샌드박스 명령을 생성한다."""
    wt_real = str(worktree_path.resolve())
    tmp_real = str(worker_tmp_dir.resolve())
    home_real = str(worker_home_dir.resolve())
    wt_git_real = str(worktree_git_dir.resolve())
    repo_git_real = repo_git_dir.resolve()
    objects_real = str((repo_git_real / "objects").resolve())
    ref_parent = str((repo_git_real / "refs" / "heads" / Path(branch_name).parent).resolve())
    log_parent = str((repo_git_real / "logs" / "refs" / "heads" / Path(branch_name).parent).resolve())

    args: List[str] = [
        bwrap_bin,
        "--die-with-parent",
        "--new-session",
        "--unshare-pid",
        "--unshare-ipc",
        "--unshare-uts",
    ]
    if deny_network:
        args.append("--unshare-net")

    args.extend(
        [
            "--ro-bind",
            "/",
            "/",
            "--dev",
            "/dev",
            "--proc",
            "/proc",
            "--tmpfs",
            "/tmp",
        ]
    )

    allowed_paths = [
        worktree_path.resolve(),
        worker_tmp_dir.resolve(),
        worker_home_dir.resolve(),
        worktree_git_dir.resolve(),
        repo_git_real / "objects",
    ]
    seen_masked: set[str] = set()
    for raw_dir in forbidden_read_dirs:
        d = Path(raw_dir).expanduser().resolve()
        if any(_path_is_equal_or_descendant(ap, d) for ap in allowed_paths):
            continue
        d_str = str(d)
        if d_str not in seen_masked:
            seen_masked.add(d_str)
            args.extend(["--tmpfs", d_str])

    # 허용된 공방 쓰기 경로만 read-write 바인드
    for rw_path in (wt_real, tmp_real, home_real, wt_git_real, objects_real, ref_parent, log_parent):
        args.extend(["--bind", rw_path, rw_path])

    args.extend(["--chdir", wt_real, "--clearenv"])
    for k in sorted(env.keys()):
        args.extend(["--setenv", k, env[k]])
    args.append("--")
    args.extend(str(c) for c in command)
    return args


# =============================================================================
# 3. 데이터 모델 (Repo / Worktree / Ask / Event / Report / Proposals)
# =============================================================================


@dataclass(frozen=True)
class RegisteredRepo:
    repo_id: str
    alias: str
    repo_path: Path
    git_dir: Path
    default_branch: str
    registered_at: float

    def to_dict(self) -> Dict[str, Any]:
        return {
            "repo_id": self.repo_id,
            "alias": self.alias,
            "repo_path": str(self.repo_path),
            "git_dir": str(self.git_dir),
            "default_branch": self.default_branch,
            "registered_at": self.registered_at,
        }


@dataclass(frozen=True)
class WorktreeHandle:
    worker_id: str
    repo_id: str
    repo_path: Path
    repo_git_dir: Path
    worker_root: Path
    worktree_path: Path
    worktree_git_dir: Path
    branch_name: str
    base_ref: str
    base_sha: str
    tmp_dir: Path
    home_dir: Path
    sandbox_profile_path: Path


@dataclass(frozen=True)
class WorkshopEvent:
    seq: int
    event_type: str
    dispatch_id: str
    repo_id: str
    worker_id: str
    timestamp: float
    payload: Dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> Dict[str, Any]:
        return {
            "seq": self.seq,
            "event_type": self.event_type,
            "dispatch_id": self.dispatch_id,
            "repo_id": self.repo_id,
            "worker_id": self.worker_id,
            "timestamp": self.timestamp,
            "payload": dict(self.payload),
        }

    def format_sse(self) -> str:
        body = json.dumps(self.to_dict(), ensure_ascii=False, sort_keys=True)
        return f"id: {self.seq}\nevent: {self.event_type}\ndata: {body}\n\n"


@dataclass(frozen=True)
class WorkshopAskCard:
    ask_id: str
    dispatch_id: str
    repo_id: str
    title: str
    question: str
    options: Tuple[str, ...]
    context: str = ""
    status: str = "pending"
    created_at: float = 0.0
    answer: Optional[str] = None
    answered_at: Optional[float] = None

    def to_dict(self) -> Dict[str, Any]:
        return {
            "ask_id": self.ask_id,
            "dispatch_id": self.dispatch_id,
            "repo_id": self.repo_id,
            "title": self.title,
            "question": self.question,
            "options": list(self.options),
            "context": self.context,
            "status": self.status,
            "created_at": self.created_at,
            "answer": self.answer,
            "answered_at": self.answered_at,
        }


@dataclass(frozen=True)
class WorkerDoneReport:
    dispatch_id: str
    worker_id: str
    repo_id: str
    repo_alias: str
    title: str
    agent: str
    branch_name: str
    base_sha: str
    head_sha: str
    files_changed: Tuple[str, ...]
    diff_stat: str
    commit_messages: Tuple[str, ...]
    commit_count: int
    summary: str
    tests_passed: Optional[bool]
    turns: int
    duration_ms: float
    finished_at: float

    def to_dict(self) -> Dict[str, Any]:
        return {
            "dispatch_id": self.dispatch_id,
            "worker_id": self.worker_id,
            "repo_id": self.repo_id,
            "repo_alias": self.repo_alias,
            "title": self.title,
            "agent": self.agent,
            "branch_name": self.branch_name,
            "base_sha": self.base_sha,
            "head_sha": self.head_sha,
            "files_changed": list(self.files_changed),
            "diff_stat": self.diff_stat,
            "commit_messages": list(self.commit_messages),
            "commit_count": self.commit_count,
            "summary": self.summary,
            "tests_passed": self.tests_passed,
            "turns": self.turns,
            "duration_ms": round(self.duration_ms, 2),
            "finished_at": self.finished_at,
        }


@dataclass(frozen=True)
class MergeProposal:
    effect_id: str
    cls: str
    verb: str
    digest: str
    face: str
    slot_key: str
    dispatch_id: str
    repo_id: str
    source_branch: str
    target_branch: str
    expected_head_sha: str
    files_changed: Tuple[str, ...]
    diff_stat: str

    def to_dict(self) -> Dict[str, Any]:
        return {
            "effect_id": self.effect_id,
            "cls": self.cls,
            "verb": self.verb,
            "digest": self.digest,
            "face": self.face,
            "slot_key": self.slot_key,
            "dispatch_id": self.dispatch_id,
            "repo_id": self.repo_id,
            "source_branch": self.source_branch,
            "target_branch": self.target_branch,
            "expected_head_sha": self.expected_head_sha,
            "files_changed": list(self.files_changed),
            "diff_stat": self.diff_stat,
        }


@dataclass(frozen=True)
class MergeExecutionResult:
    effect_id: str
    dispatch_id: str
    repo_id: str
    source_branch: str
    target_branch: str
    merged_head_sha: str
    merge_commit_sha: str
    witness_seq: int

    def to_dict(self) -> Dict[str, Any]:
        return {
            "effect_id": self.effect_id,
            "dispatch_id": self.dispatch_id,
            "repo_id": self.repo_id,
            "source_branch": self.source_branch,
            "target_branch": self.target_branch,
            "merged_head_sha": self.merged_head_sha,
            "merge_commit_sha": self.merge_commit_sha,
            "witness_seq": self.witness_seq,
        }


@dataclass(frozen=True)
class PushProposal:
    effect_id: str
    cls: str
    verb: str
    digest: str
    face: str
    slot_key: str
    repo_id: str
    remote: str
    branch: str
    expected_branch_sha: str

    def to_dict(self) -> Dict[str, Any]:
        return {
            "effect_id": self.effect_id,
            "cls": self.cls,
            "verb": self.verb,
            "digest": self.digest,
            "face": self.face,
            "slot_key": self.slot_key,
            "repo_id": self.repo_id,
            "remote": self.remote,
            "branch": self.branch,
            "expected_branch_sha": self.expected_branch_sha,
        }


@dataclass(frozen=True)
class PushExecutionResult:
    effect_id: str
    repo_id: str
    remote: str
    branch: str
    pushed_sha: str
    witness_seq: int

    def to_dict(self) -> Dict[str, Any]:
        return {
            "effect_id": self.effect_id,
            "repo_id": self.repo_id,
            "remote": self.remote,
            "branch": self.branch,
            "pushed_sha": self.pushed_sha,
            "witness_seq": self.witness_seq,
        }


# =============================================================================
# 4. 17필드 JOB SHA-256 지문 · 독립 증인 SQLite CAS · 도장 결재 원장
# =============================================================================


def compute_job_17_digest(
    *,
    effect_id: str,
    verb: str,
    cls: str,
    matter: str,
    to: Sequence[str],
    via: str = "git_workshop",
    occ: str = "",
    purpose: str = "",
    carried: Sequence[Dict[str, str]] = (),
    text_form: str = "",
    text_body: str = "",
    files: Sequence[str] = (),
    at: str = "",
    until: str = "",
    amount: int = 0,
    again: str = "",
    epoch: int = 1,
    salt: str = "",
) -> Tuple[str, Dict[str, Any]]:
    """sallim_os/gate.py 17필드 JOB 규격 정규화 JSON SHA-256 지문을 계산한다."""
    job: Dict[str, Any] = {
        "id": effect_id,
        "verb": verb,
        "cls": cls,
        "matter": matter,
        "to": sorted(str(x) for x in to),
        "via": via,
        "occ": occ,
        "purpose": purpose,
        "carried": [dict(item) for item in carried],
        "text": {"form": text_form, "body": text_body},
        "files": [str(f) for f in files],
        "at": at,
        "until": until,
        "amount": int(amount),
        "again": again,
        "epoch": int(epoch),
        "salt": salt,
    }
    assert tuple(job.keys()) == JOB_FIELDS or set(job.keys()) == set(JOB_FIELDS)
    canonical = json.dumps(job, ensure_ascii=False, sort_keys=True, separators=(",", ":")).encode("utf-8")
    digest = hashlib.sha256(canonical).hexdigest()
    return digest, job


WITNESS_SCHEMA = """
PRAGMA journal_mode = WAL;
PRAGMA synchronous = FULL;
PRAGMA foreign_keys = ON;

CREATE TABLE IF NOT EXISTS witness_claim (
    seq INTEGER PRIMARY KEY AUTOINCREMENT,
    slot_key TEXT NOT NULL UNIQUE,
    effect_id TEXT NOT NULL,
    digest TEXT NOT NULL,
    state TEXT NOT NULL CHECK (state IN ('reserved', 'confirmed', 'failed')),
    prev_hash TEXT NOT NULL,
    curr_hash TEXT NOT NULL UNIQUE,
    claimed_at INTEGER NOT NULL,
    updated_at INTEGER NOT NULL
) STRICT;

CREATE TRIGGER IF NOT EXISTS witness_claim_no_delete
BEFORE DELETE ON witness_claim
BEGIN
    SELECT RAISE(ABORT, 'witness claims are permanent');
END;
"""


@dataclass(frozen=True)
class WitnessClaimResult:
    granted: bool
    seq: int
    slot_key: str
    effect_id: str
    digest: str
    state: str
    reason: str = ""


class IndependentWorkshopWitness:
    """메인 장부 DB와 물리적으로 분리된 독립 증인 SQLite CAS 저장소."""

    def __init__(self, path: str | Path) -> None:
        self.path = Path(path).resolve()
        self.path.parent.mkdir(parents=True, exist_ok=True)
        self._init_db()

    def _connect(self) -> sqlite3.Connection:
        conn = sqlite3.connect(str(self.path), timeout=30.0, isolation_level=None)
        conn.row_factory = sqlite3.Row
        conn.execute("PRAGMA journal_mode = WAL")
        conn.execute("PRAGMA synchronous = FULL")
        conn.execute("PRAGMA busy_timeout = 30000")
        return conn

    def _init_db(self) -> None:
        conn = self._connect()
        try:
            conn.executescript(WITNESS_SCHEMA)
        finally:
            conn.close()

    def reserve_before_execute(self, slot_key: str, effect_id: str, digest: str) -> WitnessClaimResult:
        now = int(time.time())
        conn = self._connect()
        try:
            conn.execute("BEGIN IMMEDIATE")
            existing = conn.execute(
                "SELECT seq, slot_key, effect_id, digest, state FROM witness_claim WHERE slot_key = ?",
                (slot_key,),
            ).fetchone()
            if existing is not None:
                conn.execute("ROLLBACK")
                return WitnessClaimResult(
                    granted=False,
                    seq=int(existing["seq"]),
                    slot_key=existing["slot_key"],
                    effect_id=existing["effect_id"],
                    digest=existing["digest"],
                    state=existing["state"],
                    reason=f"slot_already_claimed(state={existing['state']}, effect={existing['effect_id']})",
                )

            last = conn.execute("SELECT curr_hash FROM witness_claim ORDER BY seq DESC LIMIT 1").fetchone()
            prev_hash = last["curr_hash"] if last else "0" * 64
            payload = f"{prev_hash}|{slot_key}|{effect_id}|{digest}|{now}".encode("utf-8")
            curr_hash = hashlib.sha256(payload).hexdigest()
            cur = conn.execute(
                """
                INSERT INTO witness_claim(slot_key, effect_id, digest, state, prev_hash, curr_hash, claimed_at, updated_at)
                VALUES (?, ?, ?, 'reserved', ?, ?, ?, ?)
                """,
                (slot_key, effect_id, digest, prev_hash, curr_hash, now, now),
            )
            seq = int(cur.lastrowid)
            conn.execute("COMMIT")
            return WitnessClaimResult(
                granted=True,
                seq=seq,
                slot_key=slot_key,
                effect_id=effect_id,
                digest=digest,
                state="reserved",
            )
        except Exception:
            try:
                conn.execute("ROLLBACK")
            except sqlite3.Error:
                pass
            raise
        finally:
            conn.close()

    def mark_outcome(self, slot_key: str, effect_id: str, state: str) -> None:
        if state not in ("confirmed", "failed"):
            raise ValueError(f"invalid witness outcome state: {state}")
        now = int(time.time())
        conn = self._connect()
        try:
            conn.execute("BEGIN IMMEDIATE")
            conn.execute(
                """
                UPDATE witness_claim
                SET state = ?, updated_at = ?
                WHERE slot_key = ? AND effect_id = ? AND state = 'reserved'
                """,
                (state, now, slot_key, effect_id),
            )
            conn.execute("COMMIT")
        finally:
            conn.close()

    def count_claims(self) -> int:
        conn = self._connect()
        try:
            return int(conn.execute("SELECT COUNT(*) FROM witness_claim").fetchone()[0])
        finally:
            conn.close()

    def verify_chain(self) -> bool:
        conn = self._connect()
        try:
            rows = conn.execute(
                "SELECT seq, slot_key, effect_id, digest, prev_hash, curr_hash, claimed_at FROM witness_claim ORDER BY seq ASC"
            ).fetchall()
            expected_prev = "0" * 64
            for row in rows:
                if row["prev_hash"] != expected_prev:
                    return False
                payload = (
                    f"{row['prev_hash']}|{row['slot_key']}|{row['effect_id']}|{row['digest']}|{row['claimed_at']}"
                ).encode("utf-8")
                expected_curr = hashlib.sha256(payload).hexdigest()
                if row["curr_hash"] != expected_curr:
                    return False
                expected_prev = expected_curr
            return True
        finally:
            conn.close()


LEDGER_SCHEMA = """
PRAGMA journal_mode = WAL;
PRAGMA synchronous = FULL;
PRAGMA foreign_keys = ON;

CREATE TABLE IF NOT EXISTS workshop_repos (
    repo_id TEXT PRIMARY KEY,
    alias TEXT NOT NULL,
    repo_path TEXT NOT NULL UNIQUE,
    git_dir TEXT NOT NULL,
    default_branch TEXT NOT NULL,
    registered_at REAL NOT NULL
) STRICT;

CREATE TABLE IF NOT EXISTS workshop_effects (
    effect_id TEXT PRIMARY KEY,
    cls TEXT NOT NULL CHECK (cls IN ('R2', 'R3')),
    verb TEXT NOT NULL,
    digest TEXT NOT NULL,
    face TEXT NOT NULL,
    slot_key TEXT NOT NULL,
    payload_json TEXT NOT NULL,
    job_json TEXT NOT NULL,
    state TEXT NOT NULL CHECK (state IN ('draft', 'approved', 'executed', 'conflict', 'failed', 'invalidated')),
    voice TEXT NOT NULL DEFAULT '',
    seal_proof_hash TEXT NOT NULL DEFAULT '',
    seal_nonce TEXT NOT NULL DEFAULT '',
    approved_at REAL NOT NULL DEFAULT 0,
    expires_at REAL NOT NULL DEFAULT 0,
    used INTEGER NOT NULL DEFAULT 0,
    invalidated INTEGER NOT NULL DEFAULT 0,
    created_at REAL NOT NULL
) STRICT;

CREATE TABLE IF NOT EXISTS workshop_asks (
    ask_id TEXT PRIMARY KEY,
    dispatch_id TEXT NOT NULL,
    repo_id TEXT NOT NULL,
    title TEXT NOT NULL,
    question TEXT NOT NULL,
    options_json TEXT NOT NULL,
    context TEXT NOT NULL,
    status TEXT NOT NULL CHECK (status IN ('pending', 'answered', 'cancelled')),
    created_at REAL NOT NULL,
    answer TEXT,
    answered_at REAL
) STRICT;
"""


class WorkshopSealLedger:
    """R2/R3 본체 도장 결재 및 저장소·질문 카드 영속 원장."""

    def __init__(self, db_path: str | Path, *, seal_secret: Optional[bytes] = None) -> None:
        self.db_path = Path(db_path).resolve()
        self.db_path.parent.mkdir(parents=True, exist_ok=True)
        self._seal_secret = seal_secret if seal_secret is not None else secrets.token_bytes(32)
        self._init_db()

    def _connect(self) -> sqlite3.Connection:
        conn = sqlite3.connect(str(self.db_path), timeout=30.0, isolation_level=None)
        conn.row_factory = sqlite3.Row
        conn.execute("PRAGMA journal_mode = WAL")
        conn.execute("PRAGMA synchronous = FULL")
        conn.execute("PRAGMA busy_timeout = 30000")
        return conn

    def _init_db(self) -> None:
        conn = self._connect()
        try:
            conn.executescript(LEDGER_SCHEMA)
        finally:
            conn.close()

    def _compute_seal_hmac(
        self,
        *,
        effect_id: str,
        digest: str,
        face: str,
        approved_at: float,
        expires_at: float,
        nonce: str,
    ) -> str:
        face_hash = hashlib.sha256(face.encode("utf-8")).hexdigest()
        msg = f"kordel-workshop-seal-v1|{effect_id}|{digest}|{face_hash}|{approved_at:.6f}|{expires_at:.6f}|{nonce}"
        return hmac.new(self._seal_secret, msg.encode("utf-8"), hashlib.sha256).hexdigest()

    # -- Repo persistence --
    def save_repo(self, repo: RegisteredRepo) -> None:
        conn = self._connect()
        try:
            conn.execute("BEGIN IMMEDIATE")
            conn.execute(
                """
                INSERT INTO workshop_repos(repo_id, alias, repo_path, git_dir, default_branch, registered_at)
                VALUES (?, ?, ?, ?, ?, ?)
                """,
                (
                    repo.repo_id,
                    repo.alias,
                    str(repo.repo_path),
                    str(repo.git_dir),
                    repo.default_branch,
                    repo.registered_at,
                ),
            )
            conn.execute("COMMIT")
        finally:
            conn.close()

    def get_repo(self, repo_id: str) -> Optional[RegisteredRepo]:
        conn = self._connect()
        try:
            row = conn.execute("SELECT * FROM workshop_repos WHERE repo_id = ?", (repo_id,)).fetchone()
            if row is None:
                return None
            return RegisteredRepo(
                repo_id=row["repo_id"],
                alias=row["alias"],
                repo_path=Path(row["repo_path"]),
                git_dir=Path(row["git_dir"]),
                default_branch=row["default_branch"],
                registered_at=float(row["registered_at"]),
            )
        finally:
            conn.close()

    def get_repo_by_path(self, repo_path: Path) -> Optional[RegisteredRepo]:
        conn = self._connect()
        try:
            row = conn.execute("SELECT * FROM workshop_repos WHERE repo_path = ?", (str(repo_path),)).fetchone()
            if row is None:
                return None
            return RegisteredRepo(
                repo_id=row["repo_id"],
                alias=row["alias"],
                repo_path=Path(row["repo_path"]),
                git_dir=Path(row["git_dir"]),
                default_branch=row["default_branch"],
                registered_at=float(row["registered_at"]),
            )
        finally:
            conn.close()

    def list_repos(self) -> List[RegisteredRepo]:
        conn = self._connect()
        try:
            rows = conn.execute("SELECT * FROM workshop_repos ORDER BY registered_at ASC").fetchall()
            return [
                RegisteredRepo(
                    repo_id=r["repo_id"],
                    alias=r["alias"],
                    repo_path=Path(r["repo_path"]),
                    git_dir=Path(r["git_dir"]),
                    default_branch=r["default_branch"],
                    registered_at=float(r["registered_at"]),
                )
                for r in rows
            ]
        finally:
            conn.close()

    # -- Ask cards --
    def create_ask(self, ask: WorkshopAskCard) -> None:
        conn = self._connect()
        try:
            conn.execute("BEGIN IMMEDIATE")
            conn.execute(
                """
                INSERT INTO workshop_asks(ask_id, dispatch_id, repo_id, title, question, options_json, context, status, created_at, answer, answered_at)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    ask.ask_id,
                    ask.dispatch_id,
                    ask.repo_id,
                    ask.title,
                    ask.question,
                    json.dumps(list(ask.options), ensure_ascii=False),
                    ask.context,
                    ask.status,
                    ask.created_at,
                    ask.answer,
                    ask.answered_at,
                ),
            )
            conn.execute("COMMIT")
        finally:
            conn.close()

    def answer_ask(self, ask_id: str, answer: str, *, answered_at: Optional[float] = None) -> WorkshopAskCard:
        ts = time.time() if answered_at is None else answered_at
        conn = self._connect()
        try:
            conn.execute("BEGIN IMMEDIATE")
            conn.execute(
                "UPDATE workshop_asks SET status = 'answered', answer = ?, answered_at = ? WHERE ask_id = ?",
                (answer, ts, ask_id),
            )
            row = conn.execute("SELECT * FROM workshop_asks WHERE ask_id = ?", (ask_id,)).fetchone()
            conn.execute("COMMIT")
            if row is None:
                raise WorkshopRefusal("WORKSHOP_WORKER_NOT_FOUND", f"ask_id not found: {ask_id}")
            return WorkshopAskCard(
                ask_id=row["ask_id"],
                dispatch_id=row["dispatch_id"],
                repo_id=row["repo_id"],
                title=row["title"],
                question=row["question"],
                options=tuple(json.loads(row["options_json"])),
                context=row["context"],
                status=row["status"],
                created_at=float(row["created_at"]),
                answer=row["answer"],
                answered_at=float(row["answered_at"]) if row["answered_at"] is not None else None,
            )
        finally:
            conn.close()

    def list_asks(self, dispatch_id: Optional[str] = None) -> List[WorkshopAskCard]:
        conn = self._connect()
        try:
            if dispatch_id:
                rows = conn.execute(
                    "SELECT * FROM workshop_asks WHERE dispatch_id = ? ORDER BY created_at ASC", (dispatch_id,)
                ).fetchall()
            else:
                rows = conn.execute("SELECT * FROM workshop_asks ORDER BY created_at ASC").fetchall()
            return [
                WorkshopAskCard(
                    ask_id=r["ask_id"],
                    dispatch_id=r["dispatch_id"],
                    repo_id=r["repo_id"],
                    title=r["title"],
                    question=r["question"],
                    options=tuple(json.loads(r["options_json"])),
                    context=r["context"],
                    status=r["status"],
                    created_at=float(r["created_at"]),
                    answer=r["answer"],
                    answered_at=float(r["answered_at"]) if r["answered_at"] is not None else None,
                )
                for r in rows
            ]
        finally:
            conn.close()

    # -- Effects & Seal --
    def create_effect(
        self,
        *,
        effect_id: str,
        cls: str,
        verb: str,
        digest: str,
        face: str,
        slot_key: str,
        payload: Dict[str, Any],
        job: Dict[str, Any],
    ) -> None:
        conn = self._connect()
        try:
            conn.execute("BEGIN IMMEDIATE")
            conn.execute(
                """
                INSERT INTO workshop_effects(
                    effect_id, cls, verb, digest, face, slot_key,
                    payload_json, job_json, state, created_at
                )
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, 'draft', ?)
                """,
                (
                    effect_id,
                    cls,
                    verb,
                    digest,
                    face,
                    slot_key,
                    json.dumps(payload, ensure_ascii=False, sort_keys=True),
                    json.dumps(job, ensure_ascii=False, sort_keys=True),
                    time.time(),
                ),
            )
            conn.execute("COMMIT")
        finally:
            conn.close()

    def get_effect(self, effect_id: str) -> Optional[Dict[str, Any]]:
        conn = self._connect()
        try:
            row = conn.execute("SELECT * FROM workshop_effects WHERE effect_id = ?", (effect_id,)).fetchone()
            if row is None:
                return None
            data = dict(row)
            data["payload"] = json.loads(row["payload_json"])
            data["job"] = json.loads(row["job_json"])
            return data
        finally:
            conn.close()

    def approve_with_seal(
        self,
        effect_id: str,
        *,
        seen_face: str,
        voice: str = "seal",
        now_ts: Optional[float] = None,
    ) -> str:
        """본체 네이티브 도장(voice='seal')으로 결재 카드를 승인하고 1회성 HMAC seal_proof를 발급한다."""
        if voice != "seal":
            raise WorkshopRefusal(
                "WORKSHOP_SEAL_REQUIRED",
                f"voice={voice!r} is rejected; native seal (voice='seal') is required",
            )
        ts = time.time() if now_ts is None else float(now_ts)
        expires_at = ts + SEAL_TTL_SECONDS
        nonce = secrets.token_hex(16)

        conn = self._connect()
        try:
            conn.execute("BEGIN IMMEDIATE")
            row = conn.execute("SELECT * FROM workshop_effects WHERE effect_id = ?", (effect_id,)).fetchone()
            if row is None:
                conn.execute("ROLLBACK")
                raise WorkshopRefusal("WORKSHOP_SEAL_INVALID", f"unknown effect_id: {effect_id}")
            if row["invalidated"] or row["state"] != "draft":
                conn.execute("ROLLBACK")
                raise WorkshopRefusal(
                    "WORKSHOP_SEAL_ALREADY_USED",
                    f"effect {effect_id} is not in draft state (state={row['state']})",
                )
            if not hmac.compare_digest(seen_face.encode("utf-8"), row["face"].encode("utf-8")):
                conn.execute("ROLLBACK")
                raise WorkshopRefusal(
                    "WORKSHOP_FACE_MISMATCH",
                    "seen_face does not match the exact approval card face",
                )

            seal_proof = self._compute_seal_hmac(
                effect_id=effect_id,
                digest=row["digest"],
                face=row["face"],
                approved_at=ts,
                expires_at=expires_at,
                nonce=nonce,
            )
            seal_proof_hash = hashlib.sha256(seal_proof.encode("utf-8")).hexdigest()
            conn.execute(
                """
                UPDATE workshop_effects
                SET state = 'approved',
                    voice = 'seal',
                    seal_proof_hash = ?,
                    seal_nonce = ?,
                    approved_at = ?,
                    expires_at = ?
                WHERE effect_id = ?
                """,
                (seal_proof_hash, nonce, ts, expires_at, effect_id),
            )
            conn.execute("COMMIT")
            return seal_proof
        except Exception:
            try:
                conn.execute("ROLLBACK")
            except sqlite3.Error:
                pass
            raise
        finally:
            conn.close()

    def _validate_seal_row(
        self,
        row: sqlite3.Row,
        seal_proof: str,
        *,
        expected_verb: str,
        now_ts: float,
    ) -> None:
        if row["verb"] != expected_verb:
            raise WorkshopRefusal(
                "WORKSHOP_SEAL_INVALID",
                f"effect verb mismatch: expected {expected_verb}, got {row['verb']}",
            )
        if row["state"] == "draft" or row["voice"] != "seal":
            raise WorkshopRefusal(
                "WORKSHOP_SEAL_REQUIRED",
                f"effect {row['effect_id']} has not been approved with native seal",
            )
        if row["used"]:
            raise WorkshopRefusal(
                "WORKSHOP_SEAL_ALREADY_USED",
                f"effect {row['effect_id']} seal_proof was already consumed",
            )
        if row["invalidated"] or row["state"] != "approved":
            raise WorkshopRefusal(
                "WORKSHOP_SEAL_INVALID",
                f"effect {row['effect_id']} is not executable (state={row['state']})",
            )
        if not isinstance(seal_proof, str) or not seal_proof:
            raise WorkshopRefusal("WORKSHOP_SEAL_REQUIRED", "empty seal_proof")
        expected_proof = self._compute_seal_hmac(
            effect_id=row["effect_id"],
            digest=row["digest"],
            face=row["face"],
            approved_at=float(row["approved_at"]),
            expires_at=float(row["expires_at"]),
            nonce=row["seal_nonce"],
        )
        provided_hash = hashlib.sha256(seal_proof.encode("utf-8")).hexdigest()
        if not (
            hmac.compare_digest(seal_proof, expected_proof)
            and hmac.compare_digest(provided_hash, row["seal_proof_hash"])
        ):
            raise WorkshopRefusal("WORKSHOP_SEAL_INVALID", "HMAC seal_proof verification failed")
        if now_ts > float(row["expires_at"]):
            raise WorkshopRefusal(
                "WORKSHOP_SEAL_EXPIRED",
                f"seal expired ({now_ts - float(row['approved_at']):.1f}s > {SEAL_TTL_SECONDS}s)",
            )

    def verify_seal_readonly(
        self,
        effect_id: str,
        seal_proof: str,
        *,
        expected_verb: str,
        now_ts: Optional[float] = None,
    ) -> Dict[str, Any]:
        ts = time.time() if now_ts is None else float(now_ts)
        conn = self._connect()
        try:
            row = conn.execute("SELECT * FROM workshop_effects WHERE effect_id = ?", (effect_id,)).fetchone()
            if row is None:
                raise WorkshopRefusal("WORKSHOP_SEAL_INVALID", f"unknown effect_id: {effect_id}")
            self._validate_seal_row(row, seal_proof, expected_verb=expected_verb, now_ts=ts)
            data = dict(row)
            data["payload"] = json.loads(row["payload_json"])
            data["job"] = json.loads(row["job_json"])
            return data
        finally:
            conn.close()

    def consume_seal_atomic(
        self,
        effect_id: str,
        seal_proof: str,
        *,
        expected_verb: str,
        now_ts: Optional[float] = None,
    ) -> Dict[str, Any]:
        ts = time.time() if now_ts is None else float(now_ts)
        conn = self._connect()
        try:
            conn.execute("BEGIN IMMEDIATE")
            row = conn.execute("SELECT * FROM workshop_effects WHERE effect_id = ?", (effect_id,)).fetchone()
            if row is None:
                conn.execute("ROLLBACK")
                raise WorkshopRefusal("WORKSHOP_SEAL_INVALID", f"unknown effect_id: {effect_id}")
            self._validate_seal_row(row, seal_proof, expected_verb=expected_verb, now_ts=ts)
            conn.execute("UPDATE workshop_effects SET used = 1 WHERE effect_id = ?", (effect_id,))
            conn.execute("COMMIT")
            data = dict(row)
            data["payload"] = json.loads(row["payload_json"])
            data["job"] = json.loads(row["job_json"])
            data["used"] = 1
            return data
        except Exception:
            try:
                conn.execute("ROLLBACK")
            except sqlite3.Error:
                pass
            raise
        finally:
            conn.close()

    def mark_effect_state(self, effect_id: str, state: str, *, invalidate: bool = False) -> None:
        conn = self._connect()
        try:
            conn.execute("BEGIN IMMEDIATE")
            conn.execute(
                "UPDATE workshop_effects SET state = ?, invalidated = CASE WHEN ? THEN 1 ELSE invalidated END WHERE effect_id = ?",
                (state, 1 if invalidate else 0, effect_id),
            )
            conn.execute("COMMIT")
        finally:
            conn.close()


# =============================================================================
# 5. Git 유틸리티 · 저장소 안전 레지스트리 · 격리 Worktree 관리자
# =============================================================================


def _run_git(
    args: Sequence[str],
    *,
    cwd: Path,
    check: bool = True,
    timeout: float = 60.0,
) -> subprocess.CompletedProcess:
    cmd = ["git", *args]
    env = {
        "PATH": os.environ.get("PATH", "/usr/local/bin:/usr/bin:/bin"),
        "HOME": os.environ.get("HOME", "/tmp"),
        "LANG": "en_US.UTF-8",
        "GIT_TERMINAL_PROMPT": "0",
        "GIT_CONFIG_NOSYSTEM": "1",
        "GIT_CONFIG_GLOBAL": "/dev/null",
        "GIT_AUTHOR_NAME": "Kordel Workshop Supervisor",
        "GIT_AUTHOR_EMAIL": "supervisor@kordel.local",
        "GIT_COMMITTER_NAME": "Kordel Workshop Supervisor",
        "GIT_COMMITTER_EMAIL": "supervisor@kordel.local",
    }
    proc = subprocess.run(
        cmd,
        cwd=str(cwd),
        env=env,
        capture_output=True,
        text=True,
        timeout=timeout,
    )
    if check and proc.returncode != 0:
        raise WorkshopRefusal(
            "WORKSHOP_GIT_FAILED",
            f"git {' '.join(args)} failed (rc={proc.returncode}): {proc.stderr.strip() or proc.stdout.strip()}",
            details={"cmd": cmd, "returncode": proc.returncode, "stderr": proc.stderr, "stdout": proc.stdout},
        )
    return proc


class WorkshopRepoRegistry:
    """저장소 안전 등록 관리자 — 시스템·보안·코델 장부 민감 경로 하드 블록."""

    def __init__(
        self,
        ledger: WorkshopSealLedger,
        *,
        protected_paths: Sequence[Path] = (),
        home_dir: Optional[Path] = None,
    ) -> None:
        self.ledger = ledger
        self.home_dir = (home_dir or Path.home()).resolve()
        self._protected_paths: List[Path] = [Path(p).expanduser().resolve() for p in protected_paths]

    def get_forbidden_subtree_roots(self) -> List[Path]:
        roots: List[Path] = []
        for sys_root in DEFAULT_SYSTEM_FORBIDDEN_ROOTS:
            p = Path(sys_root)
            roots.append(p)
            try:
                rp = p.resolve()
                if rp != p:
                    roots.append(rp)
            except OSError:
                pass
        for name in DEFAULT_SENSITIVE_SUBTREE_NAMES:
            roots.append((self.home_dir / name).resolve())
        roots.append((self.home_dir / ".config" / "gh").resolve())
        for pp in self._protected_paths:
            roots.append(pp)
        return roots

    def validate_repo_path_safety(self, repo_path: str | Path) -> Path:
        raw_input = Path(repo_path).expanduser()
        if not raw_input.is_absolute():
            raw_input = (Path.cwd() / raw_input)
        resolved = raw_input.resolve()

        candidates = [resolved]
        # 심볼릭 링크를 통한 우회 시도를 막기 위해 raw 경로 자체도 함께 검사
        if raw_input != resolved:
            candidates.append(raw_input)

        exact_forbidden = {Path("/"), Path("/").resolve(), self.home_dir}
        subtree_roots = self.get_forbidden_subtree_roots()

        for cand in candidates:
            if cand in exact_forbidden:
                raise WorkshopRefusal(
                    "WORKSHOP_REPO_FORBIDDEN",
                    f"forbidden root/home path cannot be registered: {cand}",
                    details={"path": str(cand)},
                )
            for root in subtree_roots:
                # 1) 민감 경로 자체이거나 그 하위 경로
                if _path_is_equal_or_descendant(cand, root):
                    raise WorkshopRefusal(
                        "WORKSHOP_REPO_FORBIDDEN",
                        f"path {cand} is inside forbidden sensitive root {root}",
                        details={"path": str(cand), "forbidden_root": str(root)},
                    )
                # 2) 민감 경로를 포함하는 상위 경로(예: ~, /Users, / 등)
                if _path_is_equal_or_descendant(root, cand):
                    raise WorkshopRefusal(
                        "WORKSHOP_REPO_FORBIDDEN",
                        f"path {cand} is an ancestor of forbidden sensitive root {root}",
                        details={"path": str(cand), "forbidden_root": str(root)},
                    )

        return resolved

    def register_repo(self, repo_path: str | Path, alias: str) -> RegisteredRepo:
        alias_clean = (alias or "").strip()
        if not alias_clean:
            raise WorkshopRefusal("WORKSHOP_MCP_INVALID", "alias must be non-empty")

        resolved = self.validate_repo_path_safety(repo_path)

        if not resolved.exists() or not resolved.is_dir():
            raise WorkshopRefusal(
                "WORKSHOP_REPO_INVALID",
                f"repository path does not exist or is not a directory: {resolved}",
            )

        inside = _run_git(["rev-parse", "--is-inside-work-tree"], cwd=resolved, check=False)
        if inside.returncode != 0 or inside.stdout.strip() != "true":
            raise WorkshopRefusal(
                "WORKSHOP_REPO_INVALID",
                f"directory is not a valid git working repository: {resolved}",
            )

        toplevel_proc = _run_git(["rev-parse", "--show-toplevel"], cwd=resolved, check=False)
        if toplevel_proc.returncode != 0 or Path(toplevel_proc.stdout.strip()).resolve() != resolved:
            raise WorkshopRefusal(
                "WORKSHOP_REPO_INVALID",
                f"path must be the git repository root (toplevel={toplevel_proc.stdout.strip()!r}): {resolved}",
            )

        git_dir_proc = _run_git(["rev-parse", "--absolute-git-dir"], cwd=resolved, check=True)
        git_dir = Path(git_dir_proc.stdout.strip()).resolve()

        head_check = _run_git(["rev-parse", "--verify", "HEAD^{commit}"], cwd=resolved, check=False)
        if head_check.returncode != 0:
            raise WorkshopRefusal(
                "WORKSHOP_REPO_INVALID",
                f"repository has no commits yet (HEAD unresolved): {resolved}",
            )

        branch_proc = _run_git(["symbolic-ref", "--short", "HEAD"], cwd=resolved, check=False)
        default_branch = branch_proc.stdout.strip() if branch_proc.returncode == 0 and branch_proc.stdout.strip() else "main"

        existing = self.ledger.get_repo_by_path(resolved)
        if existing is not None:
            return existing

        repo = RegisteredRepo(
            repo_id=f"repo_{secrets.token_hex(6)}",
            alias=alias_clean,
            repo_path=resolved,
            git_dir=git_dir,
            default_branch=default_branch,
            registered_at=time.time(),
        )
        self.ledger.save_repo(repo)
        return repo

    def get_repo(self, repo_id: str) -> RegisteredRepo:
        repo = self.ledger.get_repo(repo_id)
        if repo is None:
            raise WorkshopRefusal("WORKSHOP_REPO_NOT_FOUND", f"unknown repo_id: {repo_id}")
        return repo

    def list_repos(self) -> List[RegisteredRepo]:
        return self.ledger.list_repos()


class WorktreeManager:
    """원본 저장소를 1바이트도 건드리지 않는 격리 Git Worktree 공방 관리자."""

    def __init__(
        self,
        registry: WorkshopRepoRegistry,
        worktrees_root: str | Path,
        *,
        forbidden_read_dirs: Sequence[Path] = (),
    ) -> None:
        self.registry = registry
        self.worktrees_root = Path(worktrees_root).resolve()
        self.worktrees_root.mkdir(parents=True, exist_ok=True)
        self._forbidden_read_dirs: List[Path] = [Path(p).expanduser().resolve() for p in forbidden_read_dirs]
        self._repo_locks: Dict[str, threading.Lock] = {}
        self._meta_lock = threading.Lock()

    def _get_repo_lock(self, repo_id: str) -> threading.Lock:
        with self._meta_lock:
            lock = self._repo_locks.get(repo_id)
            if lock is None:
                lock = threading.Lock()
                self._repo_locks[repo_id] = lock
            return lock

    def create_isolated_worktree(
        self,
        repo_id: str,
        worker_id: str,
        *,
        base_ref: str = "HEAD",
        deny_network: bool = False,
    ) -> WorktreeHandle:
        _validate_safe_id(worker_id, "worker_id")
        _validate_safe_ref(base_ref, "base_ref")
        repo = self.registry.get_repo(repo_id)

        branch_name = f"kordel/worker-{worker_id}"
        worker_root = (self.worktrees_root / repo.repo_id / worker_id).resolve()
        wt_path = (worker_root / "worktree").resolve()
        tmp_dir = (worker_root / "tmp").resolve()
        home_dir = (worker_root / "home").resolve()
        sandbox_profile_path = (worker_root / "sandbox.sb").resolve()

        worker_root.mkdir(parents=True, exist_ok=True)
        tmp_dir.mkdir(parents=True, exist_ok=True)
        home_dir.mkdir(parents=True, exist_ok=True)
        (home_dir / ".config").mkdir(parents=True, exist_ok=True)
        (home_dir / ".cache").mkdir(parents=True, exist_ok=True)
        (home_dir / ".local" / "share").mkdir(parents=True, exist_ok=True)

        with self._get_repo_lock(repo.repo_id):
            base_sha = _run_git(["rev-parse", "--verify", f"{base_ref}^{{commit}}"], cwd=repo.repo_path).stdout.strip()
            _run_git(
                ["worktree", "add", "-b", branch_name, str(wt_path), base_sha],
                cwd=repo.repo_path,
            )

        # 워크트리 전용 .git 파일에서 실제 worktree gitdir 경로 추출
        wt_git_file = wt_path / ".git"
        gitdir_line = wt_git_file.read_text(encoding="utf-8").strip()
        if not gitdir_line.startswith("gitdir:"):
            raise WorkshopRefusal("WORKSHOP_GIT_FAILED", f"unexpected worktree .git file: {gitdir_line!r}")
        raw_wt_git_dir = gitdir_line.split("gitdir:", 1)[1].strip()
        wt_git_dir = Path(raw_wt_git_dir)
        if not wt_git_dir.is_absolute():
            wt_git_dir = (wt_path / wt_git_dir).resolve()
        else:
            wt_git_dir = wt_git_dir.resolve()

        # reflog 디렉터리/파일 사전 확보(첫 커밋 시에도 sandbox literal 규칙 100% 일치)
        log_ref_path = repo.git_dir / "logs" / "refs" / "heads" / branch_name
        log_ref_path.parent.mkdir(parents=True, exist_ok=True)
        if not log_ref_path.exists():
            log_ref_path.touch()

        profile_text = build_macos_seatbelt_profile(
            worktree_path=wt_path,
            worker_tmp_dir=tmp_dir,
            worker_home_dir=home_dir,
            worktree_git_dir=wt_git_dir,
            repo_git_dir=repo.git_dir,
            branch_name=branch_name,
            forbidden_read_dirs=self._forbidden_read_dirs,
            deny_network=deny_network,
        )
        sandbox_profile_path.write_text(profile_text, encoding="utf-8")

        return WorktreeHandle(
            worker_id=worker_id,
            repo_id=repo.repo_id,
            repo_path=repo.repo_path,
            repo_git_dir=repo.git_dir,
            worker_root=worker_root,
            worktree_path=wt_path,
            worktree_git_dir=wt_git_dir,
            branch_name=branch_name,
            base_ref=base_ref,
            base_sha=base_sha,
            tmp_dir=tmp_dir,
            home_dir=home_dir,
            sandbox_profile_path=sandbox_profile_path,
        )

    def get_branch_head_sha(self, repo_path: Path, branch_name: str) -> str:
        _validate_safe_ref(branch_name, "branch_name")
        return _run_git(["rev-parse", "--verify", f"refs/heads/{branch_name}^{{commit}}"], cwd=repo_path).stdout.strip()

    def collect_git_summary(self, handle: WorktreeHandle) -> Dict[str, Any]:
        head_sha = self.get_branch_head_sha(handle.repo_path, handle.branch_name)
        rev_range = f"{handle.base_sha}..{head_sha}"

        files_proc = _run_git(["diff", "--name-only", handle.base_sha, head_sha], cwd=handle.repo_path)
        files_changed = tuple(line.strip() for line in files_proc.stdout.splitlines() if line.strip())

        stat_proc = _run_git(["diff", "--stat", handle.base_sha, head_sha], cwd=handle.repo_path)
        diff_stat = stat_proc.stdout.strip()

        patch_proc = _run_git(["diff", handle.base_sha, head_sha], cwd=handle.repo_path)
        patch = patch_proc.stdout

        log_proc = _run_git(["log", "--format=%s", rev_range], cwd=handle.repo_path)
        commit_messages = tuple(line.strip() for line in log_proc.stdout.splitlines() if line.strip())

        return {
            "base_sha": handle.base_sha,
            "head_sha": head_sha,
            "files_changed": files_changed,
            "diff_stat": diff_stat,
            "patch": patch,
            "commit_messages": commit_messages,
            "commit_count": len(commit_messages),
        }

    def remove_worktree(self, handle: WorktreeHandle) -> Dict[str, Any]:
        with self._get_repo_lock(handle.repo_id):
            if handle.worktree_path.exists():
                _run_git(["worktree", "remove", "--force", str(handle.worktree_path)], cwd=handle.repo_path, check=False)
            _run_git(["worktree", "prune"], cwd=handle.repo_path, check=False)

            branch_exists = _run_git(
                ["show-ref", "--verify", f"refs/heads/{handle.branch_name}"],
                cwd=handle.repo_path,
                check=False,
            )
            branch_deleted = False
            if branch_exists.returncode == 0:
                del_proc = _run_git(["branch", "-D", handle.branch_name], cwd=handle.repo_path, check=False)
                branch_deleted = del_proc.returncode == 0

            if handle.worker_root.exists():
                shutil.rmtree(handle.worker_root, ignore_errors=False)

        return {
            "worktree_removed": not handle.worktree_path.exists(),
            "worker_root_removed": not handle.worker_root.exists(),
            "branch_deleted": branch_deleted,
            "branch_name": handle.branch_name,
        }


# =============================================================================
# 6. 코딩 CLI 워커 어댑터 (ClaudeCode / Codex / Scripted)
# =============================================================================

KORDEL_WORKER_SYSTEM_PROMPT = (
    "You are an isolated Kordel Workshop coding worker operating inside a dedicated git worktree. "
    "Do NOT run git push, do NOT touch main, and do NOT write files outside your assigned worktree. "
    "Commit your verified changes on your assigned kordel/worker-* branch. "
    "If you require a decision from the human user, output a single line starting with "
    'KORDEL_NEEDS_YOU:{"question":"...","options":["...","..."],"context":"..."} and exit.'
)


@dataclass(frozen=True)
class WorkerTurnContext:
    dispatch_id: str
    worker_id: str
    title: str
    spec: str
    turn_number: int
    worktree: WorktreeHandle
    previous_session_id: Optional[str] = None
    user_answer: Optional[str] = None
    conversation_history: Tuple[Dict[str, Any], ...] = ()
    adapter_options: Dict[str, Any] = field(default_factory=dict)


@dataclass(frozen=True)
class WorkerTurnResult:
    status: str  # "done" | "needs_you" | "failed"
    summary: str
    session_id: str = ""
    question: str = ""
    options: Tuple[str, ...] = ()
    context: str = ""
    tests_passed: Optional[bool] = None
    exit_code: int = 0
    stdout: str = ""
    stderr: str = ""
    command: Tuple[str, ...] = ()


def parse_needs_you_signal(stdout: str, tmp_dir: Optional[Path] = None) -> Optional[Dict[str, Any]]:
    """워커 출력 또는 전용 임시 폴더의 구조화 질문 신호(`KORDEL_NEEDS_YOU`)를 파싱한다."""
    if tmp_dir is not None:
        sentinel = tmp_dir / "kordel_needs_you.json"
        if sentinel.exists() and sentinel.is_file():
            try:
                data = json.loads(sentinel.read_text(encoding="utf-8"))
                sentinel.unlink()
                if isinstance(data, dict) and data.get("question"):
                    return {
                        "question": str(data["question"]),
                        "options": [str(o) for o in data.get("options", [])],
                        "context": str(data.get("context", "")),
                    }
            except (OSError, json.JSONDecodeError):
                pass

    for line in stdout.splitlines():
        stripped = line.strip()
        if stripped.startswith("KORDEL_NEEDS_YOU:"):
            raw = stripped.split("KORDEL_NEEDS_YOU:", 1)[1].strip()
            try:
                data = json.loads(raw)
                if isinstance(data, dict) and data.get("question"):
                    return {
                        "question": str(data["question"]),
                        "options": [str(o) for o in data.get("options", [])],
                        "context": str(data.get("context", "")),
                    }
            except json.JSONDecodeError:
                continue
    return None


class CodingWorkerAdapter:
    """코딩 CLI 워커 어댑터 공통 인터페이스."""

    agent_name: str = "base"

    def discover_binary(self) -> Optional[Path]:
        return None

    def prepare_turn(self, ctx: WorkerTurnContext) -> Tuple[List[str], Dict[str, str]]:
        raise NotImplementedError

    def parse_turn_output(
        self,
        *,
        returncode: int,
        stdout: str,
        stderr: str,
        command: Sequence[str],
        ctx: WorkerTurnContext,
    ) -> WorkerTurnResult:
        raise NotImplementedError


class ClaudeCodeWorkerAdapter(CodingWorkerAdapter):
    """Anthropic Claude Code CLI 비대화형 백그라운드 어댑터."""

    agent_name = "claude"

    def __init__(
        self,
        *,
        binary_path: Optional[str | Path] = None,
        model: Optional[str] = None,
        permission_mode: str = "acceptEdits",
    ) -> None:
        self._explicit_binary = Path(binary_path) if binary_path else None
        self.model = model
        self.permission_mode = permission_mode

    def discover_binary(self) -> Optional[Path]:
        if self._explicit_binary is not None:
            return self._explicit_binary if self._explicit_binary.exists() else None
        local_bin = Path.home() / ".local" / "bin" / "claude"
        if local_bin.exists():
            return local_bin
        found = shutil.which("claude")
        return Path(found) if found else None

    def build_command(self, ctx: WorkerTurnContext, *, binary_override: Optional[str] = None) -> List[str]:
        bin_path = Path(binary_override) if binary_override else self.discover_binary()
        if bin_path is None:
            raise WorkshopRefusal(
                "WORKSHOP_AGENT_UNAVAILABLE",
                "claude CLI binary not found in ~/.local/bin/claude or PATH",
            )
        if ctx.turn_number == 1 or not ctx.previous_session_id:
            prompt = f"[{ctx.title}]\n\n{ctx.spec}"
            cmd = [
                str(bin_path),
                "-p",
                prompt,
                "--output-format",
                "json",
                "--permission-mode",
                self.permission_mode,
                "--append-system-prompt",
                KORDEL_WORKER_SYSTEM_PROMPT,
            ]
        else:
            follow_up = (
                f"User answered your question with: {ctx.user_answer}\n"
                "Please continue working in the same worktree and commit the completed changes."
            )
            cmd = [
                str(bin_path),
                "-p",
                follow_up,
                "--resume",
                ctx.previous_session_id,
                "--output-format",
                "json",
                "--permission-mode",
                self.permission_mode,
            ]
        if self.model:
            cmd.extend(["--model", self.model])
        return cmd

    def prepare_turn(self, ctx: WorkerTurnContext) -> Tuple[List[str], Dict[str, str]]:
        cmd = self.build_command(ctx)
        return cmd, {}

    def parse_turn_output(
        self,
        *,
        returncode: int,
        stdout: str,
        stderr: str,
        command: Sequence[str],
        ctx: WorkerTurnContext,
    ) -> WorkerTurnResult:
        session_id = ctx.previous_session_id or ""
        text_body = stdout.strip()
        is_error = returncode != 0

        if text_body:
            try:
                parsed = json.loads(text_body)
                if isinstance(parsed, dict):
                    session_id = str(parsed.get("session_id") or session_id)
                    if "result" in parsed:
                        text_body = str(parsed.get("result") or "")
                    if parsed.get("is_error") is True:
                        is_error = True
            except json.JSONDecodeError:
                pass

        needs_you = parse_needs_you_signal(text_body + "\n" + stdout, ctx.worktree.tmp_dir)
        if needs_you is not None:
            return WorkerTurnResult(
                status="needs_you",
                summary=needs_you.get("context") or needs_you["question"],
                session_id=session_id,
                question=needs_you["question"],
                options=tuple(needs_you["options"]),
                context=needs_you.get("context", ""),
                exit_code=returncode,
                stdout=stdout,
                stderr=stderr,
                command=tuple(command),
            )

        if is_error:
            return WorkerTurnResult(
                status="failed",
                summary=stderr.strip() or text_body or f"claude exited with code {returncode}",
                session_id=session_id,
                exit_code=returncode,
                stdout=stdout,
                stderr=stderr,
                command=tuple(command),
            )

        return WorkerTurnResult(
            status="done",
            summary=text_body or "Claude Code worker completed.",
            session_id=session_id,
            exit_code=returncode,
            stdout=stdout,
            stderr=stderr,
            command=tuple(command),
        )


class CodexWorkerAdapter(CodingWorkerAdapter):
    """OpenAI Codex CLI 격리 `CODEX_HOME` 백그라운드 어댑터 (`~/.codex/config.toml` 무변조)."""

    agent_name = "codex"

    def __init__(
        self,
        *,
        binary_path: Optional[str | Path] = None,
        model: Optional[str] = None,
        sandbox_mode: str = "workspace-write",
    ) -> None:
        self._explicit_binary = Path(binary_path) if binary_path else None
        self.model = model
        self.sandbox_mode = sandbox_mode

    def discover_binary(self) -> Optional[Path]:
        if self._explicit_binary is not None:
            return self._explicit_binary if self._explicit_binary.exists() else None
        local_bin = Path.home() / ".local" / "bin" / "codex"
        if local_bin.exists():
            return local_bin
        found = shutil.which("codex")
        return Path(found) if found else None

    def prepare_isolated_codex_home(self, handle: WorktreeHandle) -> Path:
        """워커 전용 격리 `CODEX_HOME`을 생성한다. 원본 `~/.codex/config.toml`은 절대 쓰거나 수정하지 않는다."""
        codex_home = (handle.home_dir / "codex_home").resolve()
        codex_home.mkdir(parents=True, exist_ok=True)
        isolated_config = codex_home / "config.toml"
        if not isolated_config.exists():
            lines = [
                "# Kordel Workshop isolated CODEX_HOME config (never mutates ~/.codex/config.toml)",
                f'sandbox_mode = "{self.sandbox_mode}"',
            ]
            if self.model:
                lines.append(f'model = "{self.model}"')
            isolated_config.write_text("\n".join(lines) + "\n", encoding="utf-8")
        return codex_home

    def build_command(self, ctx: WorkerTurnContext, *, binary_override: Optional[str] = None) -> Tuple[List[str], Dict[str, str]]:
        bin_path = Path(binary_override) if binary_override else self.discover_binary()
        if bin_path is None:
            raise WorkshopRefusal(
                "WORKSHOP_AGENT_UNAVAILABLE",
                "codex CLI binary not found in ~/.local/bin/codex or PATH",
            )
        codex_home = self.prepare_isolated_codex_home(ctx.worktree)
        last_msg_file = (ctx.worktree.tmp_dir / f"codex_last_msg_t{ctx.turn_number}.txt").resolve()

        if ctx.turn_number == 1 or not ctx.previous_session_id:
            prompt = f"{KORDEL_WORKER_SYSTEM_PROMPT}\n\nTask [{ctx.title}]:\n{ctx.spec}"
            cmd = [
                str(bin_path),
                "exec",
                "--cd",
                str(ctx.worktree.worktree_path.resolve()),
                "--json",
                "-s",
                self.sandbox_mode,
                "-o",
                str(last_msg_file),
            ]
            if self.model:
                cmd.extend(["-m", self.model])
            cmd.append(prompt)
        else:
            follow_up = (
                f"User selected answer: {ctx.user_answer}\n"
                "Continue in the same worktree and commit the completed changes."
            )
            cmd = [
                str(bin_path),
                "exec",
                "resume",
                ctx.previous_session_id,
                "--json",
                "-o",
                str(last_msg_file),
                follow_up,
            ]
        return cmd, {"CODEX_HOME": str(codex_home)}

    def prepare_turn(self, ctx: WorkerTurnContext) -> Tuple[List[str], Dict[str, str]]:
        return self.build_command(ctx)

    def parse_turn_output(
        self,
        *,
        returncode: int,
        stdout: str,
        stderr: str,
        command: Sequence[str],
        ctx: WorkerTurnContext,
    ) -> WorkerTurnResult:
        session_id = ctx.previous_session_id or ""
        messages: List[str] = []

        for line in stdout.splitlines():
            s = line.strip()
            if not s or not s.startswith("{"):
                continue
            try:
                obj = json.loads(s)
            except json.JSONDecodeError:
                continue
            if isinstance(obj, dict):
                sid = obj.get("thread_id") or obj.get("session_id")
                if sid:
                    session_id = str(sid)
                item = obj.get("item")
                if isinstance(item, dict) and item.get("type") in ("agent_message", "message"):
                    txt = item.get("text") or item.get("content")
                    if isinstance(txt, str) and txt.strip():
                        messages.append(txt.strip())

        last_msg_file = ctx.worktree.tmp_dir / f"codex_last_msg_t{ctx.turn_number}.txt"
        if last_msg_file.exists():
            try:
                last_txt = last_msg_file.read_text(encoding="utf-8").strip()
                if last_txt:
                    messages.append(last_txt)
            except OSError:
                pass

        combined_text = "\n".join(messages) if messages else stdout.strip()
        needs_you = parse_needs_you_signal(combined_text + "\n" + stdout, ctx.worktree.tmp_dir)
        if needs_you is not None:
            return WorkerTurnResult(
                status="needs_you",
                summary=needs_you.get("context") or needs_you["question"],
                session_id=session_id,
                question=needs_you["question"],
                options=tuple(needs_you["options"]),
                context=needs_you.get("context", ""),
                exit_code=returncode,
                stdout=stdout,
                stderr=stderr,
                command=tuple(command),
            )

        if returncode != 0:
            return WorkerTurnResult(
                status="failed",
                summary=stderr.strip() or combined_text or f"codex exited with code {returncode}",
                session_id=session_id,
                exit_code=returncode,
                stdout=stdout,
                stderr=stderr,
                command=tuple(command),
            )

        return WorkerTurnResult(
            status="done",
            summary=combined_text or "Codex worker completed.",
            session_id=session_id,
            exit_code=returncode,
            stdout=stdout,
            stderr=stderr,
            command=tuple(command),
        )


class ScriptedCodingAgentAdapter(CodingWorkerAdapter):
    """로컬 오픈 모델 스크립트 & 결정론 자동화 검증용 실제 서브프로세스 백엔드."""

    agent_name = "scripted"

    def __init__(self, *, default_script: Optional[str] = None) -> None:
        self.default_script = default_script

    def discover_binary(self) -> Optional[Path]:
        return Path(sys.executable)

    def prepare_turn(self, ctx: WorkerTurnContext) -> Tuple[List[str], Dict[str, str]]:
        script_code = ctx.adapter_options.get("script") or self.default_script
        if not script_code:
            raise WorkshopRefusal(
                "WORKSHOP_AGENT_UNAVAILABLE",
                "ScriptedCodingAgentAdapter requires adapter_options['script'] or default_script",
            )
        # 스크립트는 워크트리 바깥 worker_root에 두어 워커가 스스로 변조할 수 없게 한다
        script_path = (ctx.worktree.worker_root / "worker_script.py").resolve()
        script_path.write_text(str(script_code), encoding="utf-8")

        extra_env: Dict[str, str] = {
            "KORDEL_WORKSHOP_TURN": str(ctx.turn_number),
            "KORDEL_WORKSHOP_TITLE": ctx.title,
            "KORDEL_WORKSHOP_SPEC": ctx.spec,
            "KORDEL_WORKSHOP_ANSWER": ctx.user_answer or "",
            "KORDEL_WORKSHOP_SESSION_ID": ctx.previous_session_id or f"sess_{ctx.worker_id}",
        }
        custom_env = ctx.adapter_options.get("extra_env")
        if isinstance(custom_env, dict):
            for k, v in custom_env.items():
                extra_env[str(k)] = str(v)

        cmd = [sys.executable, str(script_path)]
        return cmd, extra_env

    def parse_turn_output(
        self,
        *,
        returncode: int,
        stdout: str,
        stderr: str,
        command: Sequence[str],
        ctx: WorkerTurnContext,
    ) -> WorkerTurnResult:
        session_id = ctx.previous_session_id or f"sess_{ctx.worker_id}"
        needs_you = parse_needs_you_signal(stdout, ctx.worktree.tmp_dir)
        if needs_you is not None:
            return WorkerTurnResult(
                status="needs_you",
                summary=needs_you.get("context") or needs_you["question"],
                session_id=session_id,
                question=needs_you["question"],
                options=tuple(needs_you["options"]),
                context=needs_you.get("context", ""),
                exit_code=returncode,
                stdout=stdout,
                stderr=stderr,
                command=tuple(command),
            )

        summary_lines: List[str] = []
        tests_passed: Optional[bool] = None
        for line in stdout.splitlines():
            s = line.strip()
            if s.startswith("KORDEL_SUMMARY:"):
                summary_lines.append(s.split("KORDEL_SUMMARY:", 1)[1].strip())
            elif s.startswith("KORDEL_TESTS_PASSED:"):
                val = s.split("KORDEL_TESTS_PASSED:", 1)[1].strip().lower()
                tests_passed = val in ("1", "true", "yes", "pass")

        if returncode != 0:
            return WorkerTurnResult(
                status="failed",
                summary=stderr.strip() or stdout.strip() or f"scripted worker exited with code {returncode}",
                session_id=session_id,
                tests_passed=tests_passed,
                exit_code=returncode,
                stdout=stdout,
                stderr=stderr,
                command=tuple(command),
            )

        summary = "\n".join(summary_lines) if summary_lines else (stdout.strip() or "Scripted worker completed.")
        return WorkerTurnResult(
            status="done",
            summary=summary,
            session_id=session_id,
            tests_passed=tests_passed,
            exit_code=returncode,
            stdout=stdout,
            stderr=stderr,
            command=tuple(command),
        )


# =============================================================================
# 7. 실시간 SSE 이벤트 허브
# =============================================================================


class WorkshopSSESubscription:
    """실시간 SSE 이벤트 구독 핸들 (마루 데스크톱 & 아이폰 앱 스트림 중계용)."""

    def __init__(
        self,
        bus: "WorkshopEventBus",
        *,
        dispatch_id: Optional[str] = None,
    ) -> None:
        self._bus = bus
        self.dispatch_id = dispatch_id
        self._queue: "queue.Queue[Optional[WorkshopEvent]]" = queue.Queue()
        self._closed = False

    def _enqueue(self, event: WorkshopEvent) -> None:
        if self._closed:
            return
        if self.dispatch_id is not None and event.dispatch_id != self.dispatch_id:
            return
        self._queue.put(event)

    def get(self, timeout: Optional[float] = 5.0) -> Optional[WorkshopEvent]:
        if self._closed:
            return None
        try:
            return self._queue.get(timeout=timeout)
        except queue.Empty:
            return None

    def drain_nowait(self) -> List[WorkshopEvent]:
        items: List[WorkshopEvent] = []
        while True:
            try:
                ev = self._queue.get_nowait()
                if ev is not None:
                    items.append(ev)
            except queue.Empty:
                break
        return items

    def iter_sse(self, *, timeout: float = 5.0) -> Iterator[str]:
        while not self._closed:
            ev = self.get(timeout=timeout)
            if ev is None:
                break
            yield ev.format_sse()

    def close(self) -> None:
        if not self._closed:
            self._closed = True
            self._bus._unsubscribe(self)
            self._queue.put(None)

    def __enter__(self) -> "WorkshopSSESubscription":
        return self

    def __exit__(self, exc_type: Any, exc: Any, tb: Any) -> None:
        self.close()


class WorkshopEventBus:
    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._seq = 0
        self._history: List[WorkshopEvent] = []
        self._subs: List[WorkshopSSESubscription] = []

    def emit(
        self,
        event_type: str,
        *,
        dispatch_id: str,
        repo_id: str,
        worker_id: str,
        payload: Optional[Dict[str, Any]] = None,
    ) -> WorkshopEvent:
        if event_type not in SSE_EVENT_TYPES:
            raise ValueError(f"unknown SSE event type: {event_type}")
        with self._lock:
            self._seq += 1
            ev = WorkshopEvent(
                seq=self._seq,
                event_type=event_type,
                dispatch_id=dispatch_id,
                repo_id=repo_id,
                worker_id=worker_id,
                timestamp=time.time(),
                payload=dict(payload or {}),
            )
            self._history.append(ev)
            subs = list(self._subs)
        for sub in subs:
            sub._enqueue(ev)
        return ev

    def subscribe(
        self,
        *,
        dispatch_id: Optional[str] = None,
        since_seq: int = 0,
    ) -> WorkshopSSESubscription:
        sub = WorkshopSSESubscription(self, dispatch_id=dispatch_id)
        with self._lock:
            if since_seq >= 0:
                for ev in self._history:
                    if ev.seq > since_seq:
                        sub._enqueue(ev)
            self._subs.append(sub)
        return sub

    def _unsubscribe(self, sub: WorkshopSSESubscription) -> None:
        with self._lock:
            if sub in self._subs:
                self._subs.remove(sub)

    def history(self, dispatch_id: Optional[str] = None) -> List[WorkshopEvent]:
        with self._lock:
            if dispatch_id is None:
                return list(self._history)
            return [ev for ev in self._history if ev.dispatch_id == dispatch_id]


# =============================================================================
# 8. 워커 런타임 상태 & 메인 감독기 (`KordelCodingWorkshop`)
# =============================================================================


@dataclass
class _WorkerRuntime:
    dispatch_id: str
    worker_id: str
    repo_id: str
    repo_alias: str
    agent: str
    title: str
    spec: str
    base_ref: str
    adapter_options: Dict[str, Any]
    state: str = "queued"  # queued | running | needs_you | done | failed | merged | cleaned
    created_at: float = field(default_factory=time.time)
    started_at: Optional[float] = None
    finished_at: Optional[float] = None
    turns: int = 0
    session_id: str = ""
    worktree: Optional[WorktreeHandle] = None
    pending_ask: Optional[WorkshopAskCard] = None
    report: Optional[WorkerDoneReport] = None
    error: str = ""
    last_stdout: str = ""
    last_stderr: str = ""
    conversation: List[Dict[str, Any]] = field(default_factory=list)
    cond: threading.Condition = field(default_factory=threading.Condition, repr=False)


class KordelCodingWorkshop:
    """상주 집사 봇 ↔ 격리 Git Worktree 코딩 CLI 워커 감독기."""

    def __init__(
        self,
        workshop_root: str | Path,
        *,
        ledger_dir: Optional[str | Path] = None,
        witness_dir: Optional[str | Path] = None,
        worktrees_root: Optional[str | Path] = None,
        adapters: Optional[Dict[str, CodingWorkerAdapter]] = None,
        enable_macos_sandbox: bool = True,
        seal_secret: Optional[bytes] = None,
        extra_protected_paths: Sequence[Path] = (),
        home_dir: Optional[Path] = None,
    ) -> None:
        self.workshop_root = Path(workshop_root).resolve()
        self.ledger_dir = Path(ledger_dir).resolve() if ledger_dir else (self.workshop_root / "ledger").resolve()
        self.witness_dir = Path(witness_dir).resolve() if witness_dir else (self.workshop_root / "witness").resolve()
        self.worktrees_root = (
            Path(worktrees_root).resolve() if worktrees_root else (self.workshop_root / "worktrees").resolve()
        )
        self.ledger_dir.mkdir(parents=True, exist_ok=True)
        self.witness_dir.mkdir(parents=True, exist_ok=True)
        self.worktrees_root.mkdir(parents=True, exist_ok=True)

        self.ledger = WorkshopSealLedger(self.ledger_dir / "workshop_ledger.db", seal_secret=seal_secret)
        self.witness = IndependentWorkshopWitness(self.witness_dir / "workshop_witness.db")

        protected = [
            self.ledger_dir,
            self.witness_dir,
            self.worktrees_root,
            *(Path(p).expanduser().resolve() for p in extra_protected_paths),
        ]
        self.registry = WorkshopRepoRegistry(
            self.ledger,
            protected_paths=protected,
            home_dir=home_dir,
        )

        # 워커의 파일 읽기 차단 목록(민감 디렉터리 + 장부/증인 DB 디렉터리)
        resolved_home = (home_dir or Path.home()).resolve()
        self.forbidden_read_dirs: List[Path] = [
            self.ledger_dir,
            self.witness_dir,
            *(resolved_home / name for name in DEFAULT_SENSITIVE_SUBTREE_NAMES),
            *(Path(p).expanduser().resolve() for p in extra_protected_paths),
        ]

        self.worktrees = WorktreeManager(
            self.registry,
            self.worktrees_root,
            forbidden_read_dirs=self.forbidden_read_dirs,
        )
        self.events = WorkshopEventBus()
        self.enable_macos_sandbox = enable_macos_sandbox

        self.adapters: Dict[str, CodingWorkerAdapter] = {
            "claude": ClaudeCodeWorkerAdapter(),
            "codex": CodexWorkerAdapter(),
            "scripted": ScriptedCodingAgentAdapter(),
        }
        if adapters:
            self.adapters.update(adapters)

        self._lock = threading.Lock()
        self._workers: Dict[str, _WorkerRuntime] = {}
        self._repo_merge_locks: Dict[str, threading.Lock] = {}

    def _get_repo_merge_lock(self, repo_id: str) -> threading.Lock:
        with self._lock:
            lock = self._repo_merge_locks.get(repo_id)
            if lock is None:
                lock = threading.Lock()
                self._repo_merge_locks[repo_id] = lock
            return lock

    # -------------------------------------------------------------------------
    # 저장소 등록 & 조회
    # -------------------------------------------------------------------------
    def register_repo(self, repo_path: str | Path, alias: str) -> RegisteredRepo:
        return self.registry.register_repo(repo_path, alias)

    def list_repos(self) -> List[RegisteredRepo]:
        return self.registry.list_repos()

    # -------------------------------------------------------------------------
    # 실시간 SSE 구독
    # -------------------------------------------------------------------------
    def subscribe_sse(
        self,
        *,
        dispatch_id: Optional[str] = None,
        since_seq: int = 0,
    ) -> WorkshopSSESubscription:
        return self.events.subscribe(dispatch_id=dispatch_id, since_seq=since_seq)

    # -------------------------------------------------------------------------
    # 비동기 백그라운드 워커 파견 & 질문 카드 왕복
    # -------------------------------------------------------------------------
    def dispatch_worker(
        self,
        repo_id: str,
        agent: str,
        title: str,
        spec: str,
        *,
        base_ref: str = "HEAD",
        worker_id: Optional[str] = None,
        adapter_options: Optional[Dict[str, Any]] = None,
    ) -> str:
        repo = self.registry.get_repo(repo_id)
        if agent not in self.adapters:
            raise WorkshopRefusal("WORKSHOP_AGENT_UNAVAILABLE", f"unknown agent adapter: {agent!r}")
        if not (title or "").strip():
            raise WorkshopRefusal("WORKSHOP_MCP_INVALID", "title must be non-empty")
        if not (spec or "").strip():
            raise WorkshopRefusal("WORKSHOP_MCP_INVALID", "spec must be non-empty")
        _validate_safe_ref(base_ref, "base_ref")

        wid = _validate_safe_id(worker_id, "worker_id") if worker_id else f"w{secrets.token_hex(4)}"
        dispatch_id = f"disp_{secrets.token_hex(6)}"

        runtime = _WorkerRuntime(
            dispatch_id=dispatch_id,
            worker_id=wid,
            repo_id=repo.repo_id,
            repo_alias=repo.alias,
            agent=agent,
            title=title.strip(),
            spec=spec.strip(),
            base_ref=base_ref,
            adapter_options=dict(adapter_options or {}),
        )
        runtime.conversation.append({"role": "coordinator", "turn": 1, "content": runtime.spec, "ts": time.time()})

        with self._lock:
            self._workers[dispatch_id] = runtime

        t = threading.Thread(
            target=self._run_worker_turn_thread,
            args=(runtime, None),
            name=f"kordel-workshop-{wid}",
            daemon=True,
        )
        t.start()
        return dispatch_id

    def send_to_worker(self, dispatch_id: str, answer: str) -> Dict[str, Any]:
        """사용자가 질문 카드에서 선택한 답변을 전달해 동일 워크트리에서 후속 턴을 비동기 재개한다."""
        runtime = self._get_runtime(dispatch_id)
        answer_clean = (answer or "").strip()
        if not answer_clean:
            raise WorkshopRefusal("WORKSHOP_MCP_INVALID", "answer must be non-empty")

        with runtime.cond:
            if runtime.state != "needs_you":
                raise WorkshopRefusal(
                    "WORKSHOP_WORKER_STATE_INVALID",
                    f"worker {dispatch_id} is not waiting for user input (state={runtime.state})",
                )
            ask = runtime.pending_ask
            if ask is not None:
                answered_ask = self.ledger.answer_ask(ask.ask_id, answer_clean)
                runtime.pending_ask = None
            else:
                answered_ask = None
            runtime.state = "running"
            runtime.conversation.append(
                {
                    "role": "user",
                    "turn": runtime.turns + 1,
                    "content": answer_clean,
                    "ts": time.time(),
                }
            )
            runtime.cond.notify_all()

        t = threading.Thread(
            target=self._run_worker_turn_thread,
            args=(runtime, answer_clean),
            name=f"kordel-workshop-{runtime.worker_id}-resume",
            daemon=True,
        )
        t.start()
        return {
            "dispatch_id": dispatch_id,
            "state": "running",
            "ask": answered_ask.to_dict() if answered_ask else None,
            "resumed_worktree": str(runtime.worktree.worktree_path) if runtime.worktree else "",
        }

    def _wrap_command_in_sandbox(
        self,
        cmd: Sequence[str],
        handle: WorktreeHandle,
        env: Dict[str, str],
        *,
        deny_network: bool = False,
    ) -> List[str]:
        if sys.platform == "darwin" and self.enable_macos_sandbox:
            sb_bin = shutil.which("sandbox-exec") or "/usr/bin/sandbox-exec"
            if not Path(sb_bin).exists():
                raise WorkshopRefusal("WORKSHOP_SANDBOX_UNAVAILABLE", "macOS sandbox-exec binary not found")
            return [sb_bin, "-f", str(handle.sandbox_profile_path.resolve()), *(str(c) for c in cmd)]
        if sys.platform.startswith("linux"):
            bwrap = shutil.which("bwrap")
            if bwrap:
                return build_linux_bwrap_command(
                    cmd,
                    worktree_path=handle.worktree_path,
                    worker_tmp_dir=handle.tmp_dir,
                    worker_home_dir=handle.home_dir,
                    worktree_git_dir=handle.worktree_git_dir,
                    repo_git_dir=handle.repo_git_dir,
                    branch_name=handle.branch_name,
                    env=env,
                    forbidden_read_dirs=self.forbidden_read_dirs,
                    deny_network=deny_network,
                    bwrap_bin=bwrap,
                )
        return [str(c) for c in cmd]

    def _run_worker_turn_thread(self, runtime: _WorkerRuntime, user_answer: Optional[str]) -> None:
        adapter = self.adapters[runtime.agent]
        deny_network = bool(runtime.adapter_options.get("deny_network", False))
        timeout_sec = float(runtime.adapter_options.get("timeout_seconds", 180.0))

        try:
            if runtime.worktree is None:
                handle = self.worktrees.create_isolated_worktree(
                    runtime.repo_id,
                    runtime.worker_id,
                    base_ref=runtime.base_ref,
                    deny_network=deny_network,
                )
                with runtime.cond:
                    runtime.worktree = handle
                    runtime.state = "running"
                    runtime.started_at = time.time()
                    runtime.cond.notify_all()
                self.events.emit(
                    "worker_started",
                    dispatch_id=runtime.dispatch_id,
                    repo_id=runtime.repo_id,
                    worker_id=runtime.worker_id,
                    payload={
                        "title": runtime.title,
                        "agent": runtime.agent,
                        "branch_name": handle.branch_name,
                        "base_sha": handle.base_sha,
                        "worktree_path": str(handle.worktree_path),
                    },
                )
            else:
                handle = runtime.worktree
                self.events.emit(
                    "worker_progress",
                    dispatch_id=runtime.dispatch_id,
                    repo_id=runtime.repo_id,
                    worker_id=runtime.worker_id,
                    payload={"message": "사용자 응답을 받아 동일 워크트리에서 작업을 재개합니다.", "turn": runtime.turns + 1},
                )

            with runtime.cond:
                runtime.turns += 1
                turn_no = runtime.turns
                prev_sid = runtime.session_id or None
                conv_snap = tuple(runtime.conversation)

            ctx = WorkerTurnContext(
                dispatch_id=runtime.dispatch_id,
                worker_id=runtime.worker_id,
                title=runtime.title,
                spec=runtime.spec,
                turn_number=turn_no,
                worktree=handle,
                previous_session_id=prev_sid,
                user_answer=user_answer,
                conversation_history=conv_snap,
                adapter_options=dict(runtime.adapter_options),
            )

            raw_cmd, adapter_env = adapter.prepare_turn(ctx)
            worker_env = build_whitelisted_worker_env(
                worker_id=runtime.worker_id,
                dispatch_id=runtime.dispatch_id,
                worktree_path=handle.worktree_path,
                worker_tmp_dir=handle.tmp_dir,
                worker_home_dir=handle.home_dir,
                extra_env=adapter_env,
            )
            exec_cmd = self._wrap_command_in_sandbox(raw_cmd, handle, worker_env, deny_network=deny_network)

            with subprocess.Popen(
                exec_cmd,
                cwd=str(handle.worktree_path),
                env=worker_env,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                text=True,
                bufsize=1,
            ) as proc:
                stdout_lines: List[str] = []
                stderr_chunks: List[str] = []

                def _read_stderr() -> None:
                    assert proc.stderr is not None
                    stderr_chunks.append(proc.stderr.read())

                stderr_thread = threading.Thread(target=_read_stderr, daemon=True)
                stderr_thread.start()

                deadline = time.time() + timeout_sec
                assert proc.stdout is not None
                for line in proc.stdout:
                    stdout_lines.append(line)
                    stripped = line.strip()
                    if stripped.startswith("KORDEL_PROGRESS:"):
                        msg = stripped.split("KORDEL_PROGRESS:", 1)[1].strip()
                        self.events.emit(
                            "worker_progress",
                            dispatch_id=runtime.dispatch_id,
                            repo_id=runtime.repo_id,
                            worker_id=runtime.worker_id,
                            payload={"message": msg, "turn": turn_no},
                        )
                    if time.time() > deadline:
                        proc.kill()
                        break

                remaining = max(0.1, deadline - time.time())
                try:
                    returncode = proc.wait(timeout=remaining)
                except subprocess.TimeoutExpired:
                    proc.kill()
                    returncode = proc.wait(timeout=5.0)
                stderr_thread.join(timeout=5.0)

            stdout_str = "".join(stdout_lines)
            stderr_str = "".join(stderr_chunks)

            turn_res = adapter.parse_turn_output(
                returncode=returncode,
                stdout=stdout_str,
                stderr=stderr_str,
                command=exec_cmd,
                ctx=ctx,
            )

            with runtime.cond:
                runtime.last_stdout = stdout_str
                runtime.last_stderr = stderr_str
                if turn_res.session_id:
                    runtime.session_id = turn_res.session_id
                runtime.conversation.append(
                    {
                        "role": "worker",
                        "turn": turn_no,
                        "status": turn_res.status,
                        "summary": turn_res.summary,
                        "ts": time.time(),
                    }
                )

            if turn_res.status == "needs_you":
                ask = WorkshopAskCard(
                    ask_id=f"ask_{secrets.token_hex(6)}",
                    dispatch_id=runtime.dispatch_id,
                    repo_id=runtime.repo_id,
                    title=runtime.title,
                    question=turn_res.question,
                    options=turn_res.options,
                    context=turn_res.context,
                    status="pending",
                    created_at=time.time(),
                )
                self.ledger.create_ask(ask)
                with runtime.cond:
                    runtime.pending_ask = ask
                    runtime.state = "needs_you"
                    runtime.cond.notify_all()
                self.events.emit(
                    "worker_needs_you",
                    dispatch_id=runtime.dispatch_id,
                    repo_id=runtime.repo_id,
                    worker_id=runtime.worker_id,
                    payload=ask.to_dict(),
                )
                return

            if turn_res.status == "failed":
                with runtime.cond:
                    runtime.state = "failed"
                    runtime.error = turn_res.summary
                    runtime.finished_at = time.time()
                    runtime.cond.notify_all()
                self.events.emit(
                    "worker_failed",
                    dispatch_id=runtime.dispatch_id,
                    repo_id=runtime.repo_id,
                    worker_id=runtime.worker_id,
                    payload={
                        "error": turn_res.summary,
                        "exit_code": turn_res.exit_code,
                        "turn": turn_no,
                    },
                )
                return

            # 완료 보고서 자동 수집
            git_info = self.worktrees.collect_git_summary(handle)
            finished_ts = time.time()
            duration_ms = (finished_ts - (runtime.started_at or runtime.created_at)) * 1000.0
            report = WorkerDoneReport(
                dispatch_id=runtime.dispatch_id,
                worker_id=runtime.worker_id,
                repo_id=runtime.repo_id,
                repo_alias=runtime.repo_alias,
                title=runtime.title,
                agent=runtime.agent,
                branch_name=handle.branch_name,
                base_sha=git_info["base_sha"],
                head_sha=git_info["head_sha"],
                files_changed=git_info["files_changed"],
                diff_stat=git_info["diff_stat"],
                commit_messages=git_info["commit_messages"],
                commit_count=git_info["commit_count"],
                summary=turn_res.summary,
                tests_passed=turn_res.tests_passed,
                turns=turn_no,
                duration_ms=duration_ms,
                finished_at=finished_ts,
            )
            with runtime.cond:
                runtime.report = report
                runtime.state = "done"
                runtime.finished_at = finished_ts
                runtime.cond.notify_all()
            self.events.emit(
                "worker_done",
                dispatch_id=runtime.dispatch_id,
                repo_id=runtime.repo_id,
                worker_id=runtime.worker_id,
                payload=report.to_dict(),
            )
        except Exception as exc:
            err_msg = str(exc)
            with runtime.cond:
                runtime.state = "failed"
                runtime.error = err_msg
                runtime.finished_at = time.time()
                runtime.cond.notify_all()
            self.events.emit(
                "worker_failed",
                dispatch_id=runtime.dispatch_id,
                repo_id=runtime.repo_id,
                worker_id=runtime.worker_id,
                payload={"error": err_msg},
            )

    def _get_runtime(self, dispatch_id: str) -> _WorkerRuntime:
        with self._lock:
            rt = self._workers.get(dispatch_id)
        if rt is None:
            raise WorkshopRefusal("WORKSHOP_WORKER_NOT_FOUND", f"unknown dispatch_id: {dispatch_id}")
        return rt

    def wait_for_worker(
        self,
        dispatch_id: str,
        *,
        target_states: Sequence[str] = ("done", "failed", "needs_you", "merged", "cleaned"),
        timeout: float = 30.0,
    ) -> Dict[str, Any]:
        runtime = self._get_runtime(dispatch_id)
        deadline = time.time() + timeout
        wanted = set(target_states)
        with runtime.cond:
            while runtime.state not in wanted:
                remaining = deadline - time.time()
                if remaining <= 0:
                    break
                runtime.cond.wait(timeout=remaining)
        return self.worker_status(dispatch_id)

    def worker_status(self, dispatch_id: str) -> Dict[str, Any]:
        rt = self._get_runtime(dispatch_id)
        with rt.cond:
            return {
                "dispatch_id": rt.dispatch_id,
                "worker_id": rt.worker_id,
                "repo_id": rt.repo_id,
                "repo_alias": rt.repo_alias,
                "agent": rt.agent,
                "title": rt.title,
                "state": rt.state,
                "turns": rt.turns,
                "branch_name": rt.worktree.branch_name if rt.worktree else "",
                "worktree_path": str(rt.worktree.worktree_path) if rt.worktree else "",
                "pending_ask": rt.pending_ask.to_dict() if rt.pending_ask else None,
                "report": rt.report.to_dict() if rt.report else None,
                "error": rt.error,
                "created_at": rt.created_at,
                "started_at": rt.started_at,
                "finished_at": rt.finished_at,
            }

    def get_done_report(self, dispatch_id: str) -> Optional[WorkerDoneReport]:
        rt = self._get_runtime(dispatch_id)
        with rt.cond:
            return rt.report

    def worker_diff(self, dispatch_id: str) -> Dict[str, Any]:
        rt = self._get_runtime(dispatch_id)
        with rt.cond:
            handle = rt.worktree
        if handle is None:
            raise WorkshopRefusal("WORKSHOP_WORKER_STATE_INVALID", f"worktree not ready for {dispatch_id}")
        info = self.worktrees.collect_git_summary(handle)
        return {
            "dispatch_id": dispatch_id,
            "worker_id": handle.worker_id,
            "repo_id": handle.repo_id,
            "branch_name": handle.branch_name,
            "base_sha": info["base_sha"],
            "head_sha": info["head_sha"],
            "files_changed": list(info["files_changed"]),
            "diff_stat": info["diff_stat"],
            "commit_messages": list(info["commit_messages"]),
            "commit_count": info["commit_count"],
            "patch": info["patch"],
        }

    # -------------------------------------------------------------------------
    # R2 병합 도장 결재 & 실행 (TOCTOU 방어 + 충돌 자동 롤백)
    # -------------------------------------------------------------------------
    def propose_merge(self, dispatch_id: str, target_branch: str = "main") -> MergeProposal:
        _validate_safe_ref(target_branch, "target_branch")
        rt = self._get_runtime(dispatch_id)
        with rt.cond:
            if rt.state != "done" or rt.worktree is None:
                raise WorkshopRefusal(
                    "WORKSHOP_WORKER_STATE_INVALID",
                    f"worker {dispatch_id} must be in 'done' state before merge proposal (state={rt.state})",
                )
            handle = rt.worktree
            title = rt.title
            repo_alias = rt.repo_alias

        repo = self.registry.get_repo(handle.repo_id)
        # 대상 브랜치 실존 확인
        _run_git(["rev-parse", "--verify", f"refs/heads/{target_branch}^{{commit}}"], cwd=repo.repo_path)

        git_info = self.worktrees.collect_git_summary(handle)
        head_sha = git_info["head_sha"]
        files_changed = git_info["files_changed"]
        diff_stat = git_info["diff_stat"]

        effect_id = f"eff_merge_{secrets.token_hex(6)}"
        slot_key = f"merge|{repo.repo_id}|{handle.branch_name}|{target_branch}|{head_sha}"
        face = (
            f"[R2 코딩 공방 병합 결재]\n"
            f"저장소: {repo_alias} ({repo.repo_id})\n"
            f"작업: {title} ({dispatch_id})\n"
            f"병합 경로: {handle.branch_name} -> {target_branch}\n"
            f"확정 HEAD SHA: {head_sha}\n"
            f"변경 파일({len(files_changed)}): {', '.join(files_changed) or '(없음)'}\n"
            f"Diff 요약:\n{diff_stat or '(변경 없음)'}"
        )

        digest, job = compute_job_17_digest(
            effect_id=effect_id,
            verb="workshop.merge_branch",
            cls="R2",
            matter=f"workshop:{repo.repo_id}",
            to=[f"repo:{repo.repo_id}", f"branch:{target_branch}"],
            via="git_workshop",
            occ=head_sha,
            purpose=f"merge {handle.branch_name} into {target_branch}",
            carried=[
                {"ref": "expected_head_sha", "kind": "git_sha", "value": head_sha},
                {"ref": "source_branch", "kind": "git_ref", "value": handle.branch_name},
                {"ref": "target_branch", "kind": "git_ref", "value": target_branch},
                {"ref": "dispatch_id", "kind": "worker", "value": dispatch_id},
            ],
            text_form="diff_stat",
            text_body=diff_stat,
            files=files_changed,
            salt=slot_key,
        )

        payload = {
            "dispatch_id": dispatch_id,
            "worker_id": handle.worker_id,
            "repo_id": repo.repo_id,
            "source_branch": handle.branch_name,
            "target_branch": target_branch,
            "expected_head_sha": head_sha,
            "files_changed": list(files_changed),
            "diff_stat": diff_stat,
            "title": title,
        }
        self.ledger.create_effect(
            effect_id=effect_id,
            cls="R2",
            verb="workshop.merge_branch",
            digest=digest,
            face=face,
            slot_key=slot_key,
            payload=payload,
            job=job,
        )
        return MergeProposal(
            effect_id=effect_id,
            cls="R2",
            verb="workshop.merge_branch",
            digest=digest,
            face=face,
            slot_key=slot_key,
            dispatch_id=dispatch_id,
            repo_id=repo.repo_id,
            source_branch=handle.branch_name,
            target_branch=target_branch,
            expected_head_sha=head_sha,
            files_changed=files_changed,
            diff_stat=diff_stat,
        )

    def approve_with_seal(
        self,
        effect_id: str,
        *,
        seen_face: str,
        voice: str = "seal",
        now_ts: Optional[float] = None,
    ) -> str:
        return self.ledger.approve_with_seal(effect_id, seen_face=seen_face, voice=voice, now_ts=now_ts)

    def execute_merge(
        self,
        effect_id: str,
        seal_proof: str,
        *,
        now_ts: Optional[float] = None,
    ) -> MergeExecutionResult:
        # 1단계: 도장 읽기 전용 선검증 (미승인/위조/만료/재사용 거절)
        eff_preview = self.ledger.verify_seal_readonly(
            effect_id,
            seal_proof,
            expected_verb="workshop.merge_branch",
            now_ts=now_ts,
        )
        payload = eff_preview["payload"]
        repo_id = payload["repo_id"]
        dispatch_id = payload["dispatch_id"]
        worker_id = payload["worker_id"]
        source_branch = payload["source_branch"]
        target_branch = payload["target_branch"]
        expected_head_sha = payload["expected_head_sha"]
        repo = self.registry.get_repo(repo_id)

        with self._get_repo_merge_lock(repo_id):
            # 2단계: TOCTOU 방어 — 도장 시점 expected_head_sha vs 현재 워커 브랜치 HEAD SHA
            current_head_sha = self.worktrees.get_branch_head_sha(repo.repo_path, source_branch)
            if not hmac.compare_digest(current_head_sha, expected_head_sha):
                self.ledger.mark_effect_state(effect_id, "invalidated", invalidate=True)
                raise WorkshopRefusal(
                    "WORKSHOP_HEAD_CHANGED",
                    f"TOCTOU blocked: expected {expected_head_sha}, actual {current_head_sha}",
                    details={
                        "expected_head_sha": expected_head_sha,
                        "actual_head_sha": current_head_sha,
                        "source_branch": source_branch,
                    },
                )

            # 3단계: 원본 워킹트리 청결성 검증
            dirty = _run_git(["status", "--porcelain"], cwd=repo.repo_path).stdout.strip()
            if dirty:
                raise WorkshopRefusal(
                    "WORKSHOP_DIRTY_WORKTREE",
                    f"target repository working tree is dirty: {dirty}",
                    details={"status_porcelain": dirty},
                )

            # 4단계: 1회성 도장 원자 소비 + 독립 증인 SQLite CAS 선점
            consumed = self.ledger.consume_seal_atomic(
                effect_id,
                seal_proof,
                expected_verb="workshop.merge_branch",
                now_ts=now_ts,
            )
            claim = self.witness.reserve_before_execute(consumed["slot_key"], effect_id, consumed["digest"])
            if not claim.granted:
                raise WorkshopRefusal(
                    "WORKSHOP_WITNESS_DUPLICATE",
                    claim.reason or "duplicate merge blocked by independent witness",
                    details={"slot_key": consumed["slot_key"], "witness_seq": claim.seq},
                )

            # 5단계: 소비 직후 이중 확인(TOCTOU double-check) 후 실제 병합
            recheck_sha = self.worktrees.get_branch_head_sha(repo.repo_path, source_branch)
            if not hmac.compare_digest(recheck_sha, expected_head_sha):
                self.witness.mark_outcome(consumed["slot_key"], effect_id, "failed")
                self.ledger.mark_effect_state(effect_id, "invalidated", invalidate=True)
                raise WorkshopRefusal(
                    "WORKSHOP_HEAD_CHANGED",
                    f"TOCTOU race blocked: expected {expected_head_sha}, actual {recheck_sha}",
                )

            cur_branch = _run_git(["symbolic-ref", "--short", "HEAD"], cwd=repo.repo_path, check=False).stdout.strip()
            if cur_branch != target_branch:
                _run_git(["checkout", target_branch], cwd=repo.repo_path)

            merge_msg = f"Merge {source_branch} ({expected_head_sha[:10]}): {payload.get('title', dispatch_id)}"
            merge_proc = _run_git(
                ["merge", "--no-ff", "--no-edit", expected_head_sha, "-m", merge_msg],
                cwd=repo.repo_path,
                check=False,
            )
            if merge_proc.returncode != 0:
                conflict_proc = _run_git(
                    ["diff", "--name-only", "--diff-filter=U"],
                    cwd=repo.repo_path,
                    check=False,
                )
                conflict_files = [ln.strip() for ln in conflict_proc.stdout.splitlines() if ln.strip()]
                # 원본 100% 무손상 원상 복구
                _run_git(["merge", "--abort"], cwd=repo.repo_path, check=False)
                self.witness.mark_outcome(consumed["slot_key"], effect_id, "failed")
                self.ledger.mark_effect_state(effect_id, "conflict")
                raise WorkshopRefusal(
                    "WORKSHOP_MERGE_CONFLICT",
                    f"merge conflict on {len(conflict_files)} file(s); original {target_branch} restored cleanly",
                    details={
                        "conflict_files": conflict_files,
                        "source_branch": source_branch,
                        "target_branch": target_branch,
                        "stderr": merge_proc.stderr.strip(),
                    },
                )

            merge_commit_sha = _run_git(["rev-parse", "HEAD"], cwd=repo.repo_path).stdout.strip()
            self.witness.mark_outcome(consumed["slot_key"], effect_id, "confirmed")
            self.ledger.mark_effect_state(effect_id, "executed")

        rt = self._get_runtime(dispatch_id)
        with rt.cond:
            rt.state = "merged"
            rt.cond.notify_all()

        result = MergeExecutionResult(
            effect_id=effect_id,
            dispatch_id=dispatch_id,
            repo_id=repo_id,
            source_branch=source_branch,
            target_branch=target_branch,
            merged_head_sha=expected_head_sha,
            merge_commit_sha=merge_commit_sha,
            witness_seq=claim.seq,
        )
        self.events.emit(
            "worktree_merged",
            dispatch_id=dispatch_id,
            repo_id=repo_id,
            worker_id=worker_id,
            payload=result.to_dict(),
        )
        return result

    # -------------------------------------------------------------------------
    # R3 원격 푸시 도장 결재 & 실행 (독립 증인 CAS 정확히 1회 수행)
    # -------------------------------------------------------------------------
    def propose_push(self, repo_id: str, remote: str, branch: str) -> PushProposal:
        _validate_safe_remote(remote)
        _validate_safe_ref(branch, "branch")
        repo = self.registry.get_repo(repo_id)

        remotes = _run_git(["remote"], cwd=repo.repo_path).stdout.splitlines()
        if remote not in [r.strip() for r in remotes]:
            raise WorkshopRefusal("WORKSHOP_GIT_FAILED", f"unknown git remote: {remote!r}")

        branch_sha = self.worktrees.get_branch_head_sha(repo.repo_path, branch)
        effect_id = f"eff_push_{secrets.token_hex(6)}"
        slot_key = f"push|{repo.repo_id}|{remote}|{branch}|{branch_sha}"
        face = (
            f"[R3 원격 저장소 푸시 결재]\n"
            f"저장소: {repo.alias} ({repo.repo_id})\n"
            f"원격: {remote}\n"
            f"브랜치: {branch}\n"
            f"확정 커밋 SHA: {branch_sha}"
        )

        digest, job = compute_job_17_digest(
            effect_id=effect_id,
            verb="workshop.push_branch",
            cls="R3",
            matter=f"workshop:{repo.repo_id}",
            to=[f"remote:{remote}", f"branch:{branch}"],
            via="git_push",
            occ=branch_sha,
            purpose=f"push {branch} to {remote}",
            carried=[
                {"ref": "expected_branch_sha", "kind": "git_sha", "value": branch_sha},
                {"ref": "remote", "kind": "git_remote", "value": remote},
                {"ref": "branch", "kind": "git_ref", "value": branch},
            ],
            text_form="push_summary",
            text_body=f"{remote}/{branch}@{branch_sha}",
            files=(),
            salt=slot_key,
        )

        payload = {
            "repo_id": repo.repo_id,
            "remote": remote,
            "branch": branch,
            "expected_branch_sha": branch_sha,
        }
        self.ledger.create_effect(
            effect_id=effect_id,
            cls="R3",
            verb="workshop.push_branch",
            digest=digest,
            face=face,
            slot_key=slot_key,
            payload=payload,
            job=job,
        )
        return PushProposal(
            effect_id=effect_id,
            cls="R3",
            verb="workshop.push_branch",
            digest=digest,
            face=face,
            slot_key=slot_key,
            repo_id=repo.repo_id,
            remote=remote,
            branch=branch,
            expected_branch_sha=branch_sha,
        )

    def execute_push(
        self,
        effect_id: str,
        seal_proof: str,
        *,
        now_ts: Optional[float] = None,
    ) -> PushExecutionResult:
        eff_preview = self.ledger.verify_seal_readonly(
            effect_id,
            seal_proof,
            expected_verb="workshop.push_branch",
            now_ts=now_ts,
        )
        payload = eff_preview["payload"]
        repo_id = payload["repo_id"]
        remote = payload["remote"]
        branch = payload["branch"]
        expected_sha = payload["expected_branch_sha"]
        repo = self.registry.get_repo(repo_id)

        with self._get_repo_merge_lock(repo_id):
            current_sha = self.worktrees.get_branch_head_sha(repo.repo_path, branch)
            if not hmac.compare_digest(current_sha, expected_sha):
                self.ledger.mark_effect_state(effect_id, "invalidated", invalidate=True)
                raise WorkshopRefusal(
                    "WORKSHOP_HEAD_CHANGED",
                    f"push TOCTOU blocked: expected {expected_sha}, actual {current_sha}",
                )

            consumed = self.ledger.consume_seal_atomic(
                effect_id,
                seal_proof,
                expected_verb="workshop.push_branch",
                now_ts=now_ts,
            )
            claim = self.witness.reserve_before_execute(consumed["slot_key"], effect_id, consumed["digest"])
            if not claim.granted:
                raise WorkshopRefusal(
                    "WORKSHOP_WITNESS_DUPLICATE",
                    claim.reason or "duplicate push blocked by independent witness",
                    details={"slot_key": consumed["slot_key"], "witness_seq": claim.seq},
                )

            push_proc = _run_git(
                ["push", remote, f"{expected_sha}:refs/heads/{branch}"],
                cwd=repo.repo_path,
                check=False,
            )
            if push_proc.returncode != 0:
                self.witness.mark_outcome(consumed["slot_key"], effect_id, "failed")
                self.ledger.mark_effect_state(effect_id, "failed")
                raise WorkshopRefusal(
                    "WORKSHOP_GIT_FAILED",
                    f"git push failed: {push_proc.stderr.strip() or push_proc.stdout.strip()}",
                )

            self.witness.mark_outcome(consumed["slot_key"], effect_id, "confirmed")
            self.ledger.mark_effect_state(effect_id, "executed")

        return PushExecutionResult(
            effect_id=effect_id,
            repo_id=repo_id,
            remote=remote,
            branch=branch,
            pushed_sha=expected_sha,
            witness_seq=claim.seq,
        )

    # -------------------------------------------------------------------------
    # 워크트리 & 임시 브랜치 완전 회수
    # -------------------------------------------------------------------------
    def cleanup_worktree(self, dispatch_id: str) -> Dict[str, Any]:
        rt = self._get_runtime(dispatch_id)
        with rt.cond:
            if rt.state == "running":
                raise WorkshopRefusal(
                    "WORKSHOP_WORKER_STATE_INVALID",
                    f"cannot cleanup running worker {dispatch_id}",
                )
            handle = rt.worktree

        if handle is None:
            return {"dispatch_id": dispatch_id, "cleaned": True, "branch_deleted": False}

        info = self.worktrees.remove_worktree(handle)
        with rt.cond:
            rt.state = "cleaned"
            rt.cond.notify_all()

        self.events.emit(
            "worktree_cleaned",
            dispatch_id=dispatch_id,
            repo_id=rt.repo_id,
            worker_id=rt.worker_id,
            payload=info,
        )
        return {"dispatch_id": dispatch_id, **info}

    # -------------------------------------------------------------------------
    # MCP 도구 디스패처 (AI 집사 봇 호출 전용 — seal/execute 미노출!)
    # -------------------------------------------------------------------------
    def handle_mcp_call(self, arguments: Dict[str, Any]) -> Dict[str, Any]:
        if not isinstance(arguments, dict):
            raise WorkshopRefusal("WORKSHOP_MCP_INVALID", "arguments must be a JSON object")
        allowed_keys = set(KORDEL_CODING_WORKSHOP_TOOL_DEFINITION["inputSchema"]["properties"].keys())
        unknown = set(arguments.keys()) - allowed_keys
        if unknown:
            raise WorkshopRefusal("WORKSHOP_MCP_INVALID", f"disallowed properties: {sorted(unknown)}")

        action = arguments.get("action")
        if action == "register_repo":
            repo = self.register_repo(arguments.get("repo_path", ""), arguments.get("alias", ""))
            return {"ok": True, "action": action, "repo": repo.to_dict()}
        if action == "dispatch_worker":
            did = self.dispatch_worker(
                repo_id=str(arguments.get("repo_id", "")),
                agent=str(arguments.get("agent", "claude")),
                title=str(arguments.get("title", "")),
                spec=str(arguments.get("spec", "")),
                base_ref=str(arguments.get("base_ref", "HEAD")),
                adapter_options=arguments.get("adapter_options") if isinstance(arguments.get("adapter_options"), dict) else None,
            )
            return {"ok": True, "action": action, "dispatch_id": did}
        if action == "send_to_worker":
            res = self.send_to_worker(str(arguments.get("dispatch_id", "")), str(arguments.get("answer", "")))
            return {"ok": True, "action": action, **res}
        if action == "worker_status":
            st = self.worker_status(str(arguments.get("dispatch_id", "")))
            return {"ok": True, "action": action, "worker": st}
        if action == "worker_diff":
            diff = self.worker_diff(str(arguments.get("dispatch_id", "")))
            return {"ok": True, "action": action, "diff": diff}
        if action == "propose_merge":
            prop = self.propose_merge(
                str(arguments.get("dispatch_id", "")),
                target_branch=str(arguments.get("target_branch", "main")),
            )
            return {"ok": True, "action": action, "proposal": prop.to_dict()}
        if action == "propose_push":
            prop = self.propose_push(
                repo_id=str(arguments.get("repo_id", "")),
                remote=str(arguments.get("remote", "origin")),
                branch=str(arguments.get("branch", "main")),
            )
            return {"ok": True, "action": action, "proposal": prop.to_dict()}
        if action == "cleanup_worktree":
            info = self.cleanup_worktree(str(arguments.get("dispatch_id", "")))
            return {"ok": True, "action": action, "cleanup": info}

        raise WorkshopRefusal("WORKSHOP_MCP_INVALID", f"unsupported MCP action: {action!r}")


# =============================================================================
# 9. MCP 도구 스키마 (`KORDEL_CODING_WORKSHOP_TOOL_DEFINITION`)
# =============================================================================

KORDEL_CODING_WORKSHOP_TOOL_DEFINITION: Dict[str, Any] = {
    "name": "kordel_coding_workshop",
    "description": (
        "코델 격리 Git Worktree 코딩 공방 감독 도구. 상주 집사 봇이 백그라운드에서 "
        "Claude Code / Codex / 로컬 스크립트 워커를 파견·응답·상태조회·diff 확인하고, "
        "원본 브랜치 병합(R2)·원격 푸시(R3)는 본체 도장 결재 카드(propose_merge / propose_push)만 "
        "생성한다(도장 승인 및 실제 병합·푸시 집행은 네이티브 도장 UI와 코어 서버 전용)."
    ),
    "inputSchema": {
        "type": "object",
        "additionalProperties": False,
        "required": ["action"],
        "properties": {
            "action": {
                "type": "string",
                "enum": [
                    "register_repo",
                    "dispatch_worker",
                    "send_to_worker",
                    "worker_status",
                    "worker_diff",
                    "propose_merge",
                    "propose_push",
                    "cleanup_worktree",
                ],
                "description": "수행할 공방 동작",
            },
            "repo_path": {
                "type": "string",
                "description": "register_repo 시 등록할 Git 저장소 절대 경로",
            },
            "alias": {
                "type": "string",
                "description": "register_repo 시 사람이 부르는 저장소 별칭",
            },
            "repo_id": {
                "type": "string",
                "description": "등록된 저장소 ID (dispatch_worker, propose_push)",
            },
            "agent": {
                "type": "string",
                "enum": ["claude", "codex", "scripted"],
                "description": "dispatch_worker 시 사용할 코딩 CLI 에이전트 어댑터",
            },
            "title": {
                "type": "string",
                "description": "dispatch_worker 작업 제목",
            },
            "spec": {
                "type": "string",
                "description": "dispatch_worker 상세 코딩 지시서",
            },
            "base_ref": {
                "type": "string",
                "description": "격리 워크트리 기준 Git ref (기본 HEAD)",
            },
            "dispatch_id": {
                "type": "string",
                "description": "대상 워커 파견 ID (send_to_worker, worker_status, worker_diff, propose_merge, cleanup_worktree)",
            },
            "answer": {
                "type": "string",
                "description": "send_to_worker 시 사용자가 질문 카드에서 선택한 답변",
            },
            "target_branch": {
                "type": "string",
                "description": "propose_merge 대상 브랜치 (기본 main)",
            },
            "remote": {
                "type": "string",
                "description": "propose_push 대상 Git 원격 이름 (예: origin)",
            },
            "branch": {
                "type": "string",
                "description": "propose_push 대상 브랜치 이름 (예: main)",
            },
            "adapter_options": {
                "type": "object",
                "description": "어댑터 전용 옵션(스크립트 백엔드 등)",
            },
        },
    },
}


__all__ = [
    "SEAL_TTL_SECONDS",
    "SSE_EVENT_TYPES",
    "JOB_FIELDS",
    "WORKSHOP_ERROR_CATALOG",
    "WorkshopRefusal",
    "build_whitelisted_worker_env",
    "build_macos_seatbelt_profile",
    "build_linux_bwrap_command",
    "RegisteredRepo",
    "WorktreeHandle",
    "WorkshopEvent",
    "WorkshopAskCard",
    "WorkerDoneReport",
    "MergeProposal",
    "MergeExecutionResult",
    "PushProposal",
    "PushExecutionResult",
    "compute_job_17_digest",
    "WitnessClaimResult",
    "IndependentWorkshopWitness",
    "WorkshopSealLedger",
    "WorkshopRepoRegistry",
    "WorktreeManager",
    "WorkerTurnContext",
    "WorkerTurnResult",
    "parse_needs_you_signal",
    "CodingWorkerAdapter",
    "ClaudeCodeWorkerAdapter",
    "CodexWorkerAdapter",
    "ScriptedCodingAgentAdapter",
    "WorkshopSSESubscription",
    "WorkshopEventBus",
    "KordelCodingWorkshop",
    "KORDEL_CODING_WORKSHOP_TOOL_DEFINITION",
]
