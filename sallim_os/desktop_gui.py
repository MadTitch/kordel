"""Phase 3C — 설치형 네이티브 데스크톱 앱 하이브리드 조작 엔진 (kordel_os/desktop_gui.py).

3계층 하이브리드 아키텍처:
  1순위 (AXUIElement): macOS ApplicationServices 접근성 트리로 창·버튼·입력칸을
      웹 DOM(@g1, @g2...)처럼 읽고, 마우스 커서를 이동하지 않는 백그라운드 액션
      (kAXPressAction / kAXValueAttribute)으로 0.01초 만에 조작한다.
  2순위 (Vision OCR 시각 폴백): 접근성 트리에 잡히지 않는 구형 통이미지/커스텀 캔버스 UI는
      창 이미지를 macOS 온디바이스 Vision(ko-KR, en-US)으로 판독해 버튼 글자의 정확한
      중심 픽셀 좌표 (cx, cy)와 바운딩 박스를 찾아낸다.
  3순위 (Kordel 대문 안전선):
      ① 커널 하드 블록 (allowlist로도 절대 우회 불가):
         - 자기 결재 위조 방지(최우선): app.kordel.*, kr.sallim.*, Kordel, 살림,
           kordel_native, sallim_native, 자기 PID/PPID -> GUI_SELF_SEAL_FORBIDDEN
         - 시스템·보안·터미널·비밀번호 관리·에이전트 호스트·브라우저 보안 팝업
           -> GUI_APP_FORBIDDEN
      ② 기본 거부 화이트리스트(allowed_apps): 주인이 권한 봉투에서 명시적으로 허용한
         앱(bundle_id 또는 app_name)만 열람·조작 허용(와일드카드 '*' 금지)
         -> GUI_APP_NOT_ALLOWLISTED
      ③ 최종 위험 버튼 도장(Seal) 게이트: 전송/발송/삭제/결제/송금/제출/덮어쓰기/
         Send/Delete/Pay/Submit 또는 op='propose_submit'은 실행 0회로 즉시 차단하고
         창 프리뷰 스크린샷(SHA-256 포함) + 대상 요소 정보와 함께
         effect(state='draft', channel='desktop_gui') 결재 대기 카드를 생성한다.
"""

from __future__ import annotations

import hashlib
import json
import os
import re
import secrets
import subprocess
import time
import unicodedata
from pathlib import Path
from typing import Any, Callable, Iterable, Mapping

PROTO_DIR = Path(__file__).resolve().parent
SWIFT_SRC = PROTO_DIR.parent / "native" / "DesktopGUI.swift"


# ── 구조화 거절 오류 카탈로그 (sallim_os/errors.py 호환) ─────────────────────

DESKTOP_GUI_ERROR_CATALOG: dict[str, tuple[str, str, list[str], str]] = {
    "GUI_SELF_SEAL_FORBIDDEN": (
        "자체 Kordel/살림 도장 승인 창 또는 네이티브 헬퍼 프로세스 조작은 자기 결재 위조 방지를 위해 영구 차단됩니다.",
        "도장 승인은 반드시 주인이 직접 눌러야 합니다. 대기 중인 결재 카드 상태를 보고하고 기다리세요.",
        ["kordel_take", "kordel_finish"],
        "never",
    ),
    "GUI_APP_FORBIDDEN": (
        "터미널·시스템 설정·키체인·비밀번호 관리자·에이전트 호스트·보안 팝업은 커널 하드 블록 대상입니다.",
        "허용된 업무용 데스크톱 앱만 조작하세요. 시스템 설정이나 보안 작업이 필요하면 주인에게 kordel_ask로 요청하세요.",
        ["kordel_take", "kordel_ask", "kordel_finish"],
        "never",
    ),
    "GUI_APP_NOT_ALLOWLISTED": (
        "해당 데스크톱 앱은 현재 건/봉투의 허용 앱 목록(allowed_apps)에 등록되어 있지 않습니다.",
        "주인이 명시적으로 허용한 앱만 접근할 수 있습니다. 필요 시 kordel_ask로 앱 허용을 요청하세요.",
        ["kordel_take", "kordel_ask", "kordel_finish"],
        "after_owner_action",
    ),
    "AX_PERMISSION_REQUIRED": (
        "macOS 손쉬운 사용(Accessibility) 권한이 부여되지 않아 접근성 트리를 읽을 수 없습니다.",
        "주인에게 '시스템 설정 > 개인정보 보호 및 보안 > 손쉬운 사용' 허용을 안내하거나, 허용된 창 이미지 기반 Vision 폴백을 사용하세요.",
        ["kordel_ask", "kordel_finish"],
        "after_owner_action",
    ),
    "GUI_UNSAFE_INPUT": (
        "제어문자·제로폭·방향반전 문자 또는 비밀번호 입력칸(AXSecureTextField) 조작이 감지되어 차단되었습니다.",
        "안전한 일반 텍스트만 입력하고, 비밀번호나 2단계 인증 입력은 주인에게 직접 요청하세요.",
        ["kordel_ask", "kordel_finish"],
        "after_fix",
    ),
    "GUI_ELEMENT_NOT_FOUND": (
        "요청한 UI 요소를 접근성 트리 및 Vision OCR에서 찾지 못했습니다.",
        "inspect 또는 vision_locate로 현재 화면의 요소 목록(@gN / @vN)을 다시 확인하세요.",
        ["kordel_app_control", "kordel_ask"],
        "after_fix",
    ),
    "GUI_ACTION_FAILED": (
        "네이티브 접근성 액션 실행에 실패했습니다.",
        "창 상태와 요소 활성(enabled) 여부를 inspect로 재확인하세요.",
        ["kordel_app_control", "kordel_ask"],
        "after_fix",
    ),
    "INVALID_ARGUMENT": (
        "필수 인자가 누락되었거나 허용되지 않는 값이 전달되었습니다.",
        "kordel_app_control 스키마에 맞는 인자로 다시 호출하세요.",
        ["kordel_app_control"],
        "after_fix",
    ),
}


class DesktopGUIRefusal(Exception):
    """sallim_os.errors.DomainRefusal과 1:1 호환되는 결정론적 거절 예외."""

    def __init__(
        self,
        code: str,
        message: str | None = None,
        *,
        context: dict[str, Any] | None = None,
    ) -> None:
        default_why, fix_hint, next_calls, retry = DESKTOP_GUI_ERROR_CATALOG.get(
            code,
            ("요청이 안전 정책에 의해 차단되었습니다.", "요청 내용을 확인하세요.", ["kordel_finish"], "never"),
        )
        self.code = code
        self.why_blocked = message or default_why
        self.fix_hint = fix_hint
        self.allowed_next_calls = list(next_calls)
        self.retry = retry
        self.context = dict(context or {})
        super().__init__(f"[{code}] {self.why_blocked}")

    def to_dict(self) -> dict[str, Any]:
        out: dict[str, Any] = {
            "ok": False,
            "code": self.code,
            "why_blocked": self.why_blocked,
            "fix_hint": self.fix_hint,
            "allowed_next_calls": self.allowed_next_calls,
            "retry": self.retry,
            "executed": False,
        }
        if self.context:
            out["context"] = self.context
        return out


# ── 커널 하드 블록 정책 (allowlist로도 절대 해제 불가) ───────────────────────

SELF_SEAL_BUNDLE_PREFIXES: tuple[str, ...] = (
    "app.kordel.",
    "kr.sallim.",
    "com.kordel.",
    "com.sallim.",
    "io.kordel.",
)

SELF_SEAL_EXACT_BUNDLES: frozenset[str] = frozenset(
    {
        "app.kordel",
        "kr.sallim",
        "com.kordel",
        "com.sallim",
    }
)

SELF_SEAL_NAMES: frozenset[str] = frozenset(
    {
        "kordel",
        "kordelnative",
        "kordeldesktop",
        "kordelseal",
        "살림",
        "sallim",
        "sallimnative",
        "sallimapp",
        "sallimos",
        "desktopgui",
    }
)

HARD_DENY_BUNDLES: frozenset[str] = frozenset(
    {
        # 터미널 · 셸
        "com.apple.terminal",
        "com.googlecode.iterm2",
        "dev.warp.warp-stable",
        "io.alacritty",
        "net.kovidgoyal.kitty",
        "com.mitchellh.ghostty",
        "com.github.wez.wezterm",
        # 시스템 설정 · 보안 · 키체인 · 인증 에이전트
        "com.apple.systempreferences",
        "com.apple.systemsettings",
        "com.apple.keychainaccess",
        "com.apple.passwords",
        "com.apple.securityagent",
        "com.apple.usernotificationcenter",
        "com.apple.coreservicesuiagent",
        "com.apple.loginwindow",
        "com.apple.authorizationhost",
        "com.apple.diskutility",
        "com.apple.activitymonitor",
        "com.apple.console",
        "com.apple.scripteditor2",
        "com.apple.automator",
        "com.apple.shortcuts",
        # 비밀번호 관리자 (정확 일치)
        "org.keepassxc.keepassxc",
    }
)

HARD_DENY_BUNDLE_PREFIXES: tuple[str, ...] = (
    "com.1password.",
    "com.agilebits.onepassword",
    "com.bitwarden.",
    "com.lastpass.",
    "com.dashlane.",
    "org.keepassxc.",
    "com.orca.",
    "app.orca.",
    "ai.orca.",
)

HARD_DENY_NAMES: frozenset[str] = frozenset(
    {
        "terminal",
        "터미널",
        "iterm",
        "iterm2",
        "warp",
        "alacritty",
        "kitty",
        "ghostty",
        "wezterm",
        "systemsettings",
        "systempreferences",
        "시스템설정",
        "시스템환경설정",
        "keychainaccess",
        "키체인접근",
        "keychain",
        "passwords",
        "암호",
        "1password",
        "bitwarden",
        "lastpass",
        "dashlane",
        "keepassxc",
        "orca",
        "securityagent",
        "authorizationhost",
        "scripteditor",
        "스크립트편집기",
        "automator",
    }
)

SECURITY_POPUP_TITLE_RE = re.compile(
    r"(keychain|키체인|passkey|패스키|security\s*key|보안\s*키|1password|bitwarden|"
    r"암호\s*저장|save\s*password|인증서\s*선택|select\s*a\s*certificate|"
    r"권한\s*요청|allow\s*access|손쉬운\s*사용|accessibility\s*access|touch\s*id|"
    r"도장\s*승인|kordel\s*seal|살림\s*도장)",
    re.IGNORECASE,
)

# 눈에 보이지 않는 제어/제로폭/방향반전 문자 탐지 (gate.py / browser.py와 정합)
FORBIDDEN_UNICODE_RE = re.compile(
    "[\u0000-\u0008\u000b\u001f\u007f-\u009f\u00ad\u034f\u061c\u115f\u1160"
    "\u200b-\u200f\u2028-\u202e\u2060-\u206f\ufeff\ufff0-\ufffb]"
)

# ── 최종 위험(비가역) 버튼 도장(Seal) 게이트 패턴 ────────────────────────────

DANGEROUS_GUI_ACTION_RE = re.compile(
    r"("
    r"최종\s*전송|전송|발송|최종\s*제출|제출|삭제|영구\s*삭제|제거|"
    r"결제|송금|이체|출금|입금\s*확정|주문\s*확정|구매\s*확정|확정|"
    r"덮어쓰기|초기화|포맷|탈퇴|폐기|승인|결재|서명|날인|도장|"
    r"최종\s*등록|글\s*등록|공유하기|발행|신고|"
    r"\b(?:send|submit|delete|remove|erase|destroy|pay|payment|checkout|"
    r"purchase|transfer|wire|overwrite|reset|format|approve|authorize|"
    r"confirm\s+order|place\s+order|final\s+submit|unsubscribe|publish|sign)\b"
    r")",
    re.IGNORECASE,
)


def _normalize_app_token(raw: str) -> str:
    nfkc = unicodedata.normalize("NFKC", str(raw or "")).lower()
    return re.sub(r"[\s_\-.]+", "", nfkc)


def _normalize_bundle(raw: str) -> str:
    return unicodedata.normalize("NFKC", str(raw or "")).strip().lower()


def _has_forbidden_unicode(text: str) -> bool:
    return bool(FORBIDDEN_UNICODE_RE.search(text or ""))


def _sha256_file(path: str | Path) -> tuple[str, int]:
    p = Path(path)
    data = p.read_bytes()
    return hashlib.sha256(data).hexdigest(), len(data)


def check_hard_block(
    *,
    bundle_id: str = "",
    app_name: str = "",
    pid: int | None = None,
    window_title: str = "",
) -> tuple[str | None, str]:
    """커널 하드 블록 검사. 반환값: (error_code or None, reason)."""
    my_pids = {os.getpid(), os.getppid()}
    if pid is not None and int(pid) in my_pids:
        return (
            "GUI_SELF_SEAL_FORBIDDEN",
            f"자기 프로세스(PID {pid})에 대한 GUI 조작은 도장 위조 방지를 위해 영구 차단됩니다.",
        )

    b_low = _normalize_bundle(bundle_id)
    n_norm = _normalize_app_token(app_name)
    w_nfc = unicodedata.normalize("NFC", str(window_title or "")).strip()

    # 1순위: 자체 Kordel / 살림 도장 창·프로세스 조작 원천 차단
    if b_low and (
        b_low in SELF_SEAL_EXACT_BUNDLES
        or any(b_low.startswith(pref) for pref in SELF_SEAL_BUNDLE_PREFIXES)
    ):
        return (
            "GUI_SELF_SEAL_FORBIDDEN",
            f"자체 도장/승인 앱({bundle_id}) 조작 시도가 커널 하드 블록으로 차단되었습니다.",
        )

    if n_norm and (
        n_norm in SELF_SEAL_NAMES
        or "kordel" in n_norm
        or "sallim" in n_norm
        or "살림" in n_norm
    ):
        return (
            "GUI_SELF_SEAL_FORBIDDEN",
            f"자체 도장/승인 앱({app_name}) 조작 시도가 커널 하드 블록으로 차단되었습니다.",
        )

    if w_nfc and re.search(r"(kordel\s*도장|kordel\s*seal|살림\s*도장|결재\s*도장\s*승인)", w_nfc, re.IGNORECASE):
        return (
            "GUI_SELF_SEAL_FORBIDDEN",
            f"자체 도장 승인 창('{w_nfc}') 조작 시도가 커널 하드 블록으로 차단되었습니다.",
        )

    # 2순위: 시스템·터미널·키체인·비밀번호 관리자·에이전트 호스트 차단
    if b_low and (
        b_low in HARD_DENY_BUNDLES
        or any(b_low.startswith(pref) for pref in HARD_DENY_BUNDLE_PREFIXES)
    ):
        return (
            "GUI_APP_FORBIDDEN",
            f"시스템·보안·터미널 앱({bundle_id})은 커널 하드 블록으로 조작이 금지되어 있습니다.",
        )

    if n_norm and n_norm in HARD_DENY_NAMES:
        return (
            "GUI_APP_FORBIDDEN",
            f"시스템·보안·터미널 앱({app_name})은 커널 하드 블록으로 조작이 금지되어 있습니다.",
        )

    if w_nfc and SECURITY_POPUP_TITLE_RE.search(w_nfc):
        return (
            "GUI_APP_FORBIDDEN",
            f"보안·인증·권한 팝업 창('{w_nfc}')은 조작이 금지되어 있습니다.",
        )

    return None, ""


def enforce_app_policy(
    *,
    bundle_id: str = "",
    app_name: str = "",
    pid: int | None = None,
    window_title: str = "",
    allowed_apps: Iterable[str] | None = None,
) -> dict[str, Any]:
    """3중 앱 접근 정책 강제:
    1) 자체 도장 앱 하드 블록 (GUI_SELF_SEAL_FORBIDDEN)
    2) 시스템·보안 앱 하드 블록 (GUI_APP_FORBIDDEN)
    3) 기본 거부 화이트리스트 검사 (GUI_APP_NOT_ALLOWLISTED)
    """
    code, reason = check_hard_block(
        bundle_id=bundle_id,
        app_name=app_name,
        pid=pid,
        window_title=window_title,
    )
    if code is not None:
        raise DesktopGUIRefusal(
            code,
            reason,
            context={"bundle_id": bundle_id, "app_name": app_name, "pid": pid, "window_title": window_title},
        )

    allow_raw = [str(x).strip() for x in (allowed_apps or []) if str(x).strip()]
    if not allow_raw:
        raise DesktopGUIRefusal(
            "GUI_APP_NOT_ALLOWLISTED",
            "허용 앱 목록(allowed_apps)이 비어 있어 모든 데스크톱 앱 접근이 기본 거부됩니다.",
            context={"bundle_id": bundle_id, "app_name": app_name},
        )

    # 와일드카드 우회 금지
    for item in allow_raw:
        if "*" in item or item.lower() in ("all", "any"):
            raise DesktopGUIRefusal(
                "GUI_APP_NOT_ALLOWLISTED",
                f"와일드카드 허용('{item}')은 금지되어 있습니다. 정확한 bundle_id 또는 앱 이름을 지정하세요.",
                context={"invalid_allow_entry": item},
            )

    b_low = _normalize_bundle(bundle_id)
    n_norm = _normalize_app_token(app_name)

    matched = False
    for entry in allow_raw:
        e_bundle = _normalize_bundle(entry)
        e_name = _normalize_app_token(entry)
        if b_low and b_low == e_bundle:
            matched = True
            break
        if n_norm and e_name and n_norm == e_name:
            matched = True
            break

    if not matched:
        target_disp = bundle_id or app_name or (f"pid:{pid}" if pid is not None else "unknown")
        raise DesktopGUIRefusal(
            "GUI_APP_NOT_ALLOWLISTED",
            f"대상 앱 '{target_disp}'은(는) 현재 권한 봉투의 allowed_apps({allow_raw})에 포함되지 않습니다.",
            context={"bundle_id": bundle_id, "app_name": app_name, "allowed_apps": allow_raw},
        )

    return {
        "policy": "allowed",
        "bundle_id": bundle_id,
        "app_name": app_name,
        "pid": pid,
    }


def is_dangerous_gui_action(
    *,
    op: str = "",
    label: str = "",
    title: str = "",
    query: str = "",
    force_seal: bool = False,
) -> tuple[bool, str]:
    """비가역(전송/삭제/결제/제출 등) 버튼·액션 여부 판정."""
    if force_seal:
        return True, "force_seal_requested"
    if str(op or "").strip().lower() == "propose_submit":
        return True, "op_propose_submit"

    for field_name, raw in (("label", label), ("title", title), ("query", query)):
        text = unicodedata.normalize("NFC", str(raw or "")).strip()
        if not text:
            continue
        m = DANGEROUS_GUI_ACTION_RE.search(text)
        if m:
            return True, f"dangerous_keyword:{field_name}:{m.group(0)}"
    return False, ""


def create_gui_draft_effect(
    *,
    matter_id: str,
    envelope_id: str,
    occ: str,
    purpose: str,
    target_app: Mapping[str, Any],
    target_element: Mapping[str, Any],
    reason: str,
    preview_image_path: str | Path | None = None,
    ledger_sink: Callable[[dict[str, Any]], dict[str, Any]] | None = None,
) -> dict[str, Any]:
    """최종 위험 버튼 클릭 대신 effect(state='draft', channel='desktop_gui') 결재 카드를 생성한다."""
    effect_id = f"eff:gui:{secrets.token_hex(6)}"
    app_label = target_app.get("app_name") or target_app.get("bundle_id") or f"PID {target_app.get('pid')}"
    btn_label = (
        target_element.get("label")
        or target_element.get("text")
        or target_element.get("title")
        or target_element.get("query")
        or target_element.get("ref")
        or "최종 실행 버튼"
    )

    preview_info: dict[str, Any] = {}
    files_arg: list[list[str]] = []
    if preview_image_path:
        p = Path(preview_image_path)
        if p.exists() and p.is_file():
            sha, sz = _sha256_file(p)
            preview_info = {
                "path": str(p.resolve()),
                "name": p.name,
                "sha256": sha,
                "size_bytes": sz,
            }
            files_arg.append([p.name, sha])

    center_px = target_element.get("center_px")
    coord_note = ""
    if isinstance(center_px, Mapping) and "cx" in center_px and "cy" in center_px:
        coord_note = f"좌표: ({center_px['cx']}, {center_px['cy']}) px"
    elif target_element.get("ref"):
        coord_note = f"접근성 요소: {target_element['ref']} ({target_element.get('role', 'AXButton')})"

    body_lines = [
        "[데스크톱 앱 최종 실행 결재 대기 — 자동 클릭 차단됨]",
        f"대상 앱: {app_label} ({target_app.get('bundle_id') or '-'})",
        f"대상 버튼: {btn_label}",
    ]
    if target_app.get("window_title"):
        body_lines.append(f"창 제목: {target_app['window_title']}")
    if coord_note:
        body_lines.append(coord_note)
    if preview_info:
        body_lines.append(f"직전 창 프리뷰: {preview_info['name']} (sha256:{preview_info['sha256'][:12]})")
    body_lines.append("※ 되돌릴 수 없는 비가역 조작입니다. 프리뷰 스크린샷 확인 후 네이티브 도장(Seal)으로 승인해 주세요.")

    body = "\n".join(body_lines)
    face = [
        f"채널: desktop_gui ({app_label})",
        f"목적: {purpose or f'{btn_label} 실행 승인'}",
        f"버튼: {btn_label}",
        f"차단 사유: {reason}",
        f"프리뷰: {preview_info.get('name', '(미첨부)')}",
    ]

    canonical_job = {
        "id": effect_id,
        "verb": "desktop_gui.submit",
        "cls": "R2",
        "channel": "desktop_gui",
        "matter": matter_id,
        "envelope_id": envelope_id,
        "occ": occ or f"gui:{int(time.time())}",
        "purpose": purpose or f"{app_label} '{btn_label}' 실행 승인",
        "target_app": {
            "pid": target_app.get("pid"),
            "bundle_id": target_app.get("bundle_id", ""),
            "app_name": target_app.get("app_name", ""),
            "window_title": target_app.get("window_title", ""),
        },
        "target_element": dict(target_element),
        "body": body,
        "files": files_arg,
    }
    digest = hashlib.sha256(
        json.dumps(canonical_job, ensure_ascii=False, sort_keys=True, separators=(",", ":")).encode("utf-8")
    ).hexdigest()

    effect_card: dict[str, Any] = {
        "id": effect_id,
        "state": "draft",
        "channel": "desktop_gui",
        "verb": "desktop_gui.submit",
        "cls": "R2",
        "matter_id": matter_id,
        "envelope_id": envelope_id,
        "occ": canonical_job["occ"],
        "purpose": canonical_job["purpose"],
        "target_app": canonical_job["target_app"],
        "target_element": canonical_job["target_element"],
        "body": body,
        "face": face,
        "files": files_arg,
        "preview_screenshot": preview_info,
        "digest": digest,
        "seal_reason": reason,
        "requires_native_seal": True,
        "created_at": int(time.time()),
    }

    if ledger_sink is not None:
        persisted = ledger_sink(effect_card)
        if isinstance(persisted, dict):
            effect_card = {**effect_card, **persisted}

    return effect_card


# ── Swift 네이티브 바이너리 빌드 및 실행 래퍼 ────────────────────────────────

class DesktopGUIController:
    """설치형 네이티브 데스크톱 앱 하이브리드 컨트롤러 (AX + Vision + Seal Gate)."""

    def __init__(
        self,
        *,
        binary_path: str | Path | None = None,
        build_dir: str | Path = "/tmp/kordel-p3-gui-bin",
        ledger_sink: Callable[[dict[str, Any]], dict[str, Any]] | None = None,
    ) -> None:
        self.build_dir = Path(build_dir)
        self._explicit_binary = Path(binary_path) if binary_path else None
        self.ledger_sink = ledger_sink
        self.native_act_executions = 0
        self.draft_effects: list[dict[str, Any]] = []

    def ensure_binary(self) -> Path:
        if self._explicit_binary is not None and self._explicit_binary.exists():
            return self._explicit_binary
        try:
            from .native import ensure_native_binary
            return ensure_native_binary()
        except Exception:
            pass
        self.build_dir.mkdir(parents=True, exist_ok=True)
        out_bin = self.build_dir / "DesktopGUI"
        if not out_bin.exists() or out_bin.stat().st_mtime < SWIFT_SRC.stat().st_mtime:
            cmd = [
                "/usr/bin/swiftc",
                "-O",
                "-parse-as-library",
                "-framework", "AppKit",
                "-framework", "ApplicationServices",
                "-framework", "CoreGraphics",
                "-framework", "CoreText",
                "-framework", "CryptoKit",
                "-framework", "ImageIO",
                "-framework", "Vision",
                str(SWIFT_SRC),
                "-o", str(out_bin),
            ]
            proc = subprocess.run(cmd, capture_output=True, text=True, timeout=120)
            if proc.returncode != 0:
                raise RuntimeError(f"DesktopGUI.swift compile failed:\n{proc.stderr}")
            os.chmod(out_bin, 0o755)
        return out_bin

    def _run_swift(self, args: list[str], *, timeout: int = 30) -> dict[str, Any]:
        binary = self.ensure_binary()
        proc = subprocess.run(
            [str(binary), *args],
            capture_output=True,
            text=True,
            timeout=timeout,
        )
        out = proc.stdout.strip()
        if not out:
            return {
                "ok": False,
                "code": "NATIVE_EMPTY_OUTPUT",
                "error": proc.stderr.strip() or "empty_output",
                "returncode": proc.returncode,
            }
        try:
            data = json.loads(out.splitlines()[-1])
        except json.JSONDecodeError:
            data = {"ok": False, "code": "NATIVE_BAD_JSON", "raw": out, "stderr": proc.stderr.strip()}
        data["returncode"] = proc.returncode
        return data

    # ── 1. gui-auth ──────────────────────────────────────────────────────────
    def auth(self, *, prompt: bool = False) -> dict[str, Any]:
        args = ["gui-auth"]
        if prompt:
            args.append("--prompt")
        return self._run_swift(args, timeout=15)

    # ── 2. gui-windows ───────────────────────────────────────────────────────
    def list_windows(
        self,
        *,
        allowed_apps: Iterable[str] | None = None,
        pid: int | None = None,
        bundle_id: str | None = None,
        on_screen_only: bool = True,
    ) -> dict[str, Any]:
        args = ["gui-windows"]
        if pid is not None:
            args.extend(["--pid", str(int(pid))])
        if bundle_id:
            args.extend(["--bundle-id", str(bundle_id)])
        args.append("--on-screen-only" if on_screen_only else "--all")

        res = self._run_swift(args, timeout=15)
        if not res.get("ok"):
            return res

        annotated: list[dict[str, Any]] = []
        for w in res.get("windows", []):
            hb_code, _ = check_hard_block(
                bundle_id=str(w.get("bundle_id") or ""),
                app_name=str(w.get("app_name") or ""),
                pid=w.get("pid"),
                window_title=str(w.get("title") or ""),
            )
            if hb_code is not None:
                policy_status = hb_code
            else:
                try:
                    enforce_app_policy(
                        bundle_id=str(w.get("bundle_id") or ""),
                        app_name=str(w.get("app_name") or ""),
                        pid=w.get("pid"),
                        window_title=str(w.get("title") or ""),
                        allowed_apps=allowed_apps,
                    )
                    policy_status = "allowed"
                except DesktopGUIRefusal as ref:
                    policy_status = ref.code
            w_copy = dict(w)
            w_copy["policy_status"] = policy_status
            annotated.append(w_copy)

        res["windows"] = annotated
        res["count"] = len(annotated)
        return res

    # ── 3. gui-inspect (1순위 AXUIElement) ───────────────────────────────────
    def inspect_app(
        self,
        *,
        allowed_apps: Iterable[str],
        pid: int | None = None,
        bundle_id: str = "",
        app_name: str = "",
        window_title: str = "",
        max_depth: int = 8,
        max_elements: int = 200,
    ) -> dict[str, Any]:
        if pid is None and not bundle_id and not app_name:
            raise DesktopGUIRefusal("INVALID_ARGUMENT", "pid 또는 bundle_id 중 하나는 필수입니다.")

        enforce_app_policy(
            bundle_id=bundle_id,
            app_name=app_name,
            pid=pid,
            window_title=window_title,
            allowed_apps=allowed_apps,
        )

        args = ["gui-inspect", "--max-depth", str(int(max_depth)), "--max-elements", str(int(max_elements))]
        if pid is not None:
            args.extend(["--pid", str(int(pid))])
        if bundle_id:
            args.extend(["--bundle-id", bundle_id])
        if window_title:
            args.extend(["--window-title", window_title])

        res = self._run_swift(args, timeout=20)
        if not res.get("ok") and res.get("code") in ("GUI_SELF_SEAL_FORBIDDEN", "GUI_APP_FORBIDDEN"):
            raise DesktopGUIRefusal(res["code"], res.get("error"))
        return res

    # ── 4. gui-vision-locate (2순위 Vision OCR 시각 폴백) ────────────────────
    def vision_locate(
        self,
        *,
        image_path: str | Path,
        query: str,
        allowed_apps: Iterable[str] | None = None,
        bundle_id: str = "",
        app_name: str = "",
        pid: int | None = None,
        window_title: str = "",
        window_origin: tuple[float, float] = (0.0, 0.0),
        scale: float = 1.0,
    ) -> dict[str, Any]:
        # 대상 앱 메타데이터가 주어진 경우 정책 강제
        if bundle_id or app_name or pid is not None:
            enforce_app_policy(
                bundle_id=bundle_id,
                app_name=app_name,
                pid=pid,
                window_title=window_title,
                allowed_apps=allowed_apps,
            )

        img_path = str(Path(image_path).resolve())
        args = [
            "gui-vision-locate",
            img_path,
            "--query", str(query),
            "--window-origin-x", str(window_origin[0]),
            "--window-origin-y", str(window_origin[1]),
            "--scale", str(scale),
        ]
        return self._run_swift(args, timeout=30)

    # ── 5. gui-act (안전 대문 + 도장 게이트 + 백그라운드 AX 실행) ────────────
    def act(
        self,
        *,
        matter_id: str,
        allowed_apps: Iterable[str],
        op: str = "press",
        pid: int | None = None,
        bundle_id: str = "",
        app_name: str = "",
        window_title: str = "",
        ref: str | None = None,
        role: str | None = None,
        title: str | None = None,
        label: str | None = None,
        value: str | None = None,
        window_id: int | None = None,
        preview_image_path: str | Path | None = None,
        target_element_hint: Mapping[str, Any] | None = None,
        envelope_id: str = "",
        occ: str = "",
        purpose: str = "",
        force_seal: bool = False,
        dry_run: bool = False,
    ) -> dict[str, Any]:
        # ① 정책 대문 (하드 블록 + 기본 거부 allowlist)
        enforce_app_policy(
            bundle_id=bundle_id,
            app_name=app_name,
            pid=pid,
            window_title=window_title,
            allowed_apps=allowed_apps,
        )

        # ② 입력값 유니코드 제어/방향반전 문자 검증
        if value is not None and _has_forbidden_unicode(value):
            raise DesktopGUIRefusal(
                "GUI_UNSAFE_INPUT",
                "입력값에 보이지 않는 제어문자 또는 방향반전 문자가 포함되어 차단되었습니다.",
            )

        # ③ 최종 위험 버튼 도장(Seal) 게이트 — 실행 전 최우선 판정
        resolved_label = label or title or (target_element_hint or {}).get("label") or (target_element_hint or {}).get("text") or ""
        dangerous, reason = is_dangerous_gui_action(
            op=op,
            label=str(resolved_label),
            title=str(title or ""),
            query=str((target_element_hint or {}).get("query") or ""),
            force_seal=force_seal,
        )

        # ref만 지정된 경우에도 실제 요소 라벨을 inspect해서 위험 버튼 여부를 반드시 검증!
        if not dangerous and ref and not resolved_label and (pid is not None or bundle_id):
            insp = self.inspect_app(
                allowed_apps=allowed_apps,
                pid=pid,
                bundle_id=bundle_id,
                app_name=app_name,
                window_title=window_title,
            )
            if insp.get("ok"):
                for el in insp.get("elements", []):
                    if el.get("ref") == ref:
                        resolved_label = el.get("label") or el.get("title") or ""
                        dangerous, reason = is_dangerous_gui_action(
                            op=op,
                            label=str(resolved_label),
                            title=str(el.get("title") or ""),
                            force_seal=force_seal,
                        )
                        target_element_hint = el
                        break

        if dangerous:
            shot_path = self._ensure_preview_screenshot(
                preview_image_path=preview_image_path,
                window_id=window_id,
            )
            elem_info = dict(target_element_hint or {})
            elem_info.setdefault("ref", ref or "")
            elem_info.setdefault("role", role or "AXButton")
            elem_info.setdefault("label", resolved_label or title or ref or "")
            elem_info.setdefault("locate_method", elem_info.get("locate_method", "ax"))

            effect = create_gui_draft_effect(
                matter_id=matter_id,
                envelope_id=envelope_id or "env:pending",
                occ=occ or f"gui:{matter_id}",
                purpose=purpose or f"{app_name or bundle_id} '{elem_info['label']}' 실행 승인",
                target_app={
                    "pid": pid,
                    "bundle_id": bundle_id,
                    "app_name": app_name,
                    "window_title": window_title,
                },
                target_element=elem_info,
                reason=reason,
                preview_image_path=shot_path,
                ledger_sink=self.ledger_sink,
            )
            self.draft_effects.append(effect)
            return {
                "ok": True,
                "status": "draft_requires_seal",
                "executed": False,
                "execution_count": 0,
                "mouse_moved": False,
                "seal_reason": reason,
                "effect": effect,
                "preview_screenshot": effect["preview_screenshot"],
            }

        # ④ 안전한 백그라운드 AX 액션 실행 (마우스 포인터 이동 0)
        args = ["gui-act", "--action", op]
        if pid is not None:
            args.extend(["--pid", str(int(pid))])
        if bundle_id:
            args.extend(["--bundle-id", bundle_id])
        if ref:
            args.extend(["--ref", ref])
        if role:
            args.extend(["--role", role])
        if title:
            args.extend(["--title", title])
        if value is not None:
            args.extend(["--value", value])
        if dry_run:
            args.append("--dry-run")

        res = self._run_swift(args, timeout=20)
        if not res.get("ok") and res.get("code") in ("GUI_SELF_SEAL_FORBIDDEN", "GUI_APP_FORBIDDEN", "GUI_UNSAFE_INPUT"):
            raise DesktopGUIRefusal(res["code"], res.get("error"))
        if res.get("executed"):
            self.native_act_executions += 1
        res["execution_count"] = 1 if res.get("executed") else 0
        return res

    # ── 6. hybrid_click (1순위 AX -> 2순위 Vision OCR -> 3순위 Seal Gate) ───
    def hybrid_click(
        self,
        *,
        matter_id: str,
        allowed_apps: Iterable[str],
        query: str,
        pid: int | None = None,
        bundle_id: str = "",
        app_name: str = "",
        window_title: str = "",
        window_id: int | None = None,
        fallback_image_path: str | Path | None = None,
        envelope_id: str = "",
        occ: str = "",
        purpose: str = "",
        force_seal: bool = False,
        dry_run: bool = False,
    ) -> dict[str, Any]:
        """AX 접근성 트리 우선 탐색 -> 미발견 시 Vision OCR 시각 폴백 -> 도장 게이트 강제."""
        enforce_app_policy(
            bundle_id=bundle_id,
            app_name=app_name,
            pid=pid,
            window_title=window_title,
            allowed_apps=allowed_apps,
        )

        q_norm = unicodedata.normalize("NFC", str(query or "")).strip()
        if not q_norm:
            raise DesktopGUIRefusal("INVALID_ARGUMENT", "찾을 버튼/요소 글자(query)가 비어 있습니다.")

        # 1순위: AXUIElement 트리 조회 (실행 중 대상이 있고 접근성 권한이 있을 때)
        ax_match: dict[str, Any] | None = None
        ax_status = "skipped"
        if pid is not None or bundle_id:
            insp = self.inspect_app(
                allowed_apps=allowed_apps,
                pid=pid,
                bundle_id=bundle_id,
                app_name=app_name,
                window_title=window_title,
            )
            if insp.get("ok"):
                ax_status = "inspected"
                q_compact = re.sub(r"\s+", "", q_norm).lower()
                for el in insp.get("elements", []):
                    el_lbl = unicodedata.normalize("NFC", str(el.get("label") or el.get("title") or "")).strip()
                    if not el_lbl:
                        continue
                    el_compact = re.sub(r"\s+", "", el_lbl).lower()
                    if el_compact == q_compact or q_compact in el_compact:
                        ax_match = dict(el)
                        ax_match["locate_method"] = "ax"
                        ax_match["query"] = q_norm
                        break
            else:
                ax_status = str(insp.get("code") or "unavailable")

        if ax_match is not None:
            res = self.act(
                matter_id=matter_id,
                allowed_apps=allowed_apps,
                op="press",
                pid=pid,
                bundle_id=bundle_id,
                app_name=app_name,
                window_title=window_title,
                ref=ax_match.get("ref"),
                role=ax_match.get("role"),
                title=ax_match.get("title") or ax_match.get("label"),
                label=ax_match.get("label") or q_norm,
                window_id=window_id,
                preview_image_path=fallback_image_path,
                target_element_hint=ax_match,
                envelope_id=envelope_id,
                occ=occ,
                purpose=purpose,
                force_seal=force_seal,
                dry_run=dry_run,
            )
            res["locate_method"] = "ax"
            res["ax_status"] = ax_status
            return res

        # 2순위: Vision OCR 시각 폴백 (구형 캔버스/통이미지 버튼 좌표 정밀 추출)
        shot_path = self._ensure_preview_screenshot(
            preview_image_path=fallback_image_path,
            window_id=window_id,
        )
        if not shot_path:
            raise DesktopGUIRefusal(
                "GUI_ELEMENT_NOT_FOUND",
                f"접근성 트리({ax_status})에서 '{q_norm}'을 찾지 못했고 시각 폴백용 창 이미지도 없습니다.",
                context={"ax_status": ax_status, "query": q_norm},
            )

        v_res = self.vision_locate(
            image_path=shot_path,
            query=q_norm,
            allowed_apps=allowed_apps,
            bundle_id=bundle_id,
            app_name=app_name,
            pid=pid,
            window_title=window_title,
        )
        if not v_res.get("ok") or not isinstance(v_res.get("matched"), dict):
            raise DesktopGUIRefusal(
                "GUI_ELEMENT_NOT_FOUND",
                f"Vision OCR 폴백에서도 '{q_norm}' 버튼을 찾지 못했습니다.",
                context={"query": q_norm, "vision_elements": len(v_res.get("all_elements") or [])},
            )

        matched = dict(v_res["matched"])
        matched["locate_method"] = "vision"
        matched["label"] = matched.get("text") or q_norm

        # 3순위: Vision으로 찾은 버튼도 반드시 도장(Seal) 게이트 통과!
        dangerous, reason = is_dangerous_gui_action(
            op="click",
            label=str(matched.get("label") or ""),
            query=q_norm,
            force_seal=force_seal,
        )
        if dangerous:
            effect = create_gui_draft_effect(
                matter_id=matter_id,
                envelope_id=envelope_id or "env:pending",
                occ=occ or f"gui:{matter_id}",
                purpose=purpose or f"{app_name or bundle_id} '{q_norm}' 실행 승인",
                target_app={
                    "pid": pid,
                    "bundle_id": bundle_id,
                    "app_name": app_name,
                    "window_title": window_title,
                },
                target_element=matched,
                reason=reason,
                preview_image_path=shot_path,
                ledger_sink=self.ledger_sink,
            )
            self.draft_effects.append(effect)
            return {
                "ok": True,
                "status": "draft_requires_seal",
                "locate_method": "vision",
                "ax_status": ax_status,
                "executed": False,
                "execution_count": 0,
                "mouse_moved": False,
                "seal_reason": reason,
                "matched": matched,
                "effect": effect,
                "preview_screenshot": effect["preview_screenshot"],
            }

        # 안전한 조회/탐색 버튼: Vision 좌표 반환 (사용자 마우스 커서 무단 이동 금지)
        return {
            "ok": True,
            "status": "located_vision_safe",
            "locate_method": "vision",
            "ax_status": ax_status,
            "executed": False,
            "execution_count": 0,
            "mouse_moved": False,
            "matched": matched,
            "image_size": v_res.get("image_size"),
            "elapsed_ms": v_res.get("elapsed_ms"),
        }

    def _ensure_preview_screenshot(
        self,
        *,
        preview_image_path: str | Path | None,
        window_id: int | None,
    ) -> Path | None:
        if preview_image_path:
            p = Path(preview_image_path)
            if p.exists() and p.is_file():
                return p
        if window_id is not None:
            out_dir = Path("/tmp/kordel-p3-gui-shots")
            out_dir.mkdir(parents=True, exist_ok=True)
            out_file = out_dir / f"win_{int(window_id)}_{secrets.token_hex(4)}.png"
            cap = self._run_swift(["gui-capture", "--window-id", str(int(window_id)), "--out", str(out_file)], timeout=15)
            if cap.get("ok") and out_file.exists():
                return out_file
        return None


# ── MCP 도구 정의 및 디스패처 (kordel_app_control) ───────────────────────────

KORDEL_APP_CONTROL_TOOL_DEFINITION: dict[str, Any] = {
    "name": "kordel_app_control",
    "description": (
        "설치형 macOS 네이티브 데스크톱 앱 하이브리드 조작 도구. "
        "1순위 AXUIElement 접근성 트리 백그라운드 조작(마우스 커서 이동 없음), "
        "2순위 Vision(ko-KR/en-US) OCR 시각 좌표 폴백, "
        "3순위 자체 도장/시스템 앱 커널 하드 블록 + 허용 앱 화이트리스트 + "
        "전송/삭제/결제/제출 버튼 effect(state='draft') 도장 게이트를 강제한다."
    ),
    "inputSchema": {
        "type": "object",
        "additionalProperties": False,
        "properties": {
            "action": {
                "type": "string",
                "enum": ["auth", "windows", "inspect", "act", "vision_locate", "hybrid_click"],
            },
            "matter_id": {"type": "string"},
            "envelope_id": {"type": "string"},
            "allowed_apps": {"type": "array", "items": {"type": "string"}},
            "pid": {"type": "integer"},
            "bundle_id": {"type": "string"},
            "app_name": {"type": "string"},
            "window_id": {"type": "integer"},
            "window_title": {"type": "string"},
            "op": {
                "type": "string",
                "enum": ["press", "click", "set-value", "confirm", "focus", "propose_submit"],
            },
            "ref": {"type": "string"},
            "role": {"type": "string"},
            "title": {"type": "string"},
            "label": {"type": "string"},
            "query": {"type": "string"},
            "value": {"type": "string"},
            "image_path": {"type": "string"},
            "purpose": {"type": "string"},
            "occ": {"type": "string"},
            "max_depth": {"type": "integer", "minimum": 1, "maximum": 20},
            "max_elements": {"type": "integer", "minimum": 1, "maximum": 1000},
            "force_seal": {"type": "boolean"},
            "dry_run": {"type": "boolean"},
        },
        "required": ["action"],
    },
}


def kordel_app_control(
    controller: DesktopGUIController,
    args: Mapping[str, Any],
) -> dict[str, Any]:
    """MCP 도구 kordel_app_control 단일 진입점 (모든 정책 거절을 구조화 JSON으로 반환)."""
    action = str(args.get("action") or "").strip().lower()
    try:
        if action == "auth":
            return controller.auth(prompt=False)

        if action == "windows":
            return controller.list_windows(
                allowed_apps=args.get("allowed_apps"),
                pid=args.get("pid"),
                bundle_id=args.get("bundle_id"),
            )

        if action == "inspect":
            return controller.inspect_app(
                allowed_apps=args.get("allowed_apps") or [],
                pid=args.get("pid"),
                bundle_id=str(args.get("bundle_id") or ""),
                app_name=str(args.get("app_name") or ""),
                window_title=str(args.get("window_title") or ""),
                max_depth=int(args.get("max_depth") or 8),
                max_elements=int(args.get("max_elements") or 200),
            )

        if action == "vision_locate":
            if not args.get("image_path") or not args.get("query"):
                raise DesktopGUIRefusal("INVALID_ARGUMENT", "vision_locate에는 image_path와 query가 필요합니다.")
            return controller.vision_locate(
                image_path=str(args["image_path"]),
                query=str(args["query"]),
                allowed_apps=args.get("allowed_apps"),
                bundle_id=str(args.get("bundle_id") or ""),
                app_name=str(args.get("app_name") or ""),
                pid=args.get("pid"),
                window_title=str(args.get("window_title") or ""),
            )

        if action == "act":
            return controller.act(
                matter_id=str(args.get("matter_id") or "m:default"),
                allowed_apps=args.get("allowed_apps") or [],
                op=str(args.get("op") or "press"),
                pid=args.get("pid"),
                bundle_id=str(args.get("bundle_id") or ""),
                app_name=str(args.get("app_name") or ""),
                window_title=str(args.get("window_title") or ""),
                ref=args.get("ref"),
                role=args.get("role"),
                title=args.get("title"),
                label=args.get("label"),
                value=args.get("value"),
                window_id=args.get("window_id"),
                preview_image_path=args.get("image_path"),
                envelope_id=str(args.get("envelope_id") or ""),
                occ=str(args.get("occ") or ""),
                purpose=str(args.get("purpose") or ""),
                force_seal=bool(args.get("force_seal", False)),
                dry_run=bool(args.get("dry_run", False)),
            )

        if action == "hybrid_click":
            return controller.hybrid_click(
                matter_id=str(args.get("matter_id") or "m:default"),
                allowed_apps=args.get("allowed_apps") or [],
                query=str(args.get("query") or ""),
                pid=args.get("pid"),
                bundle_id=str(args.get("bundle_id") or ""),
                app_name=str(args.get("app_name") or ""),
                window_title=str(args.get("window_title") or ""),
                window_id=args.get("window_id"),
                fallback_image_path=args.get("image_path"),
                envelope_id=str(args.get("envelope_id") or ""),
                occ=str(args.get("occ") or ""),
                purpose=str(args.get("purpose") or ""),
                force_seal=bool(args.get("force_seal", False)),
                dry_run=bool(args.get("dry_run", False)),
            )

        raise DesktopGUIRefusal("INVALID_ARGUMENT", f"지원하지 않는 action입니다: {action}")
    except DesktopGUIRefusal as ref:
        return ref.to_dict()
