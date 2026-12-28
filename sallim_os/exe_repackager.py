"""Kordel Phase 3E — Windows .exe Auto-Repackager & Linux/Cross-Platform App Installer.

표준 라이브러리 100% 구현 (외부 의존성 0개, Python 3.9+ 호환).

핵심 구성:
  1. 정적 PE32 / PE32+ & 오버레이 해부기 (`inspect_exe`)
     - DOS Header(MZ, e_lfanew) → PE\\0\\0 → COFF File Header(x86/x64/ARM64)
       → Optional Header(PE32 0x10b / PE32+ 0x20b, Subsystem, 16 Data Directories)
       → Section Table & RVA-to-file-offset 변환기
     - Import Directory Table (#1) & Delay-Import Table (#13) RVA 실순회
     - CLR Runtime Header (#15, index 14) .NET CIL 탐지
     - Overlay / 내장 페이로드 스캐너: Chromium ASAR(Pickle+JSON), ZIP/JAR, NSIS,
       Inno Setup, PyInstaller(MEI\\x0c\\x0b\\x0a\\x0b\\x0e), 커널 드라이버(.sys/ntoskrnl.exe)
     - 분석 단계에서 대상 .exe를 절대 실행(subprocess)하지 않음.
  2. 보안 게이트 & 아카이브 방어
     - ZipSlip / AsarSlip 경로 탈출 및 심볼릭 링크 100% 차단 (`EXE_ARCHIVE_TRAVERSAL_BLOCKED`)
     - 압축 폭탄 / 단일·총합 바이트·파일 수 상한 100% 차단 (`EXE_PAYLOAD_LIMIT_EXCEEDED`)
     - R3 결재 도장(Seal: verb='system.install_app', 1회성 HMAC seal_proof, 10분 만료)
       + 독립 SQLite 증인(IndependentInstallWitness) CAS 선점
  3. 3단 자동 리패키징 & 격리 설치기 (`KordelExeRepackager`)
     - Tier 1 (`native_repackage`): Electron ASAR / Java JAR / .NET CIL 네이티브 앱 번들
     - Tier 2 (`wine_bottle`): 임포트 DLL 기반 자동 튜닝(한글 폰트 .reg, vcrun2022, dxvk)
       + 격리 WINEPREFIX + bwrap 장부·키체인 격리 런처
     - Tier 3 (`kvm_winapps_seamless`): 커널 드라이버/보안모듈 감지 시 KVM/WinApps 단일 창 위임
     - Freedesktop `.desktop` 엔트리(`applications/kordel-<app_id>.desktop`) 생성,
       목록 조회(`list_installed_apps`), 잔여 0바이트 완전 제거(`uninstall_app`).
"""

from __future__ import annotations

import hashlib
import hmac
import io
import json
import os
import re
import secrets
import shlex
import shutil
import sqlite3
import stat
import struct
import time
import zipfile
from dataclasses import asdict, dataclass, field
from pathlib import Path
from typing import Any, Callable, Optional


# ---------------------------------------------------------------------------
# 0. 상수 · 오류 카탈로그 · MCP 도구 정의
# ---------------------------------------------------------------------------

SEAL_TTL_SECONDS = 600  # 10분 만료
DEFAULT_INSTALL_VERB = "system.install_app"
DEFAULT_UNINSTALL_VERB = "system.uninstall_app"

PE_MACHINE_MAP: dict[int, str] = {
    0x014C: "x86",
    0x8664: "x64",
    0xAA64: "ARM64",
    0x01C4: "ARMNT",
    0x0200: "IA64",
}

PE_SUBSYSTEM_MAP: dict[int, str] = {
    0: "UNKNOWN",
    1: "NATIVE",
    2: "WINDOWS_GUI",
    3: "WINDOWS_CUI",
    5: "OS2_CUI",
    7: "POSIX_CUI",
    9: "WINDOWS_CE_GUI",
    10: "EFI_APPLICATION",
    11: "EFI_BOOT_SERVICE_DRIVER",
    12: "EFI_RUNTIME_DRIVER",
    13: "EFI_ROM",
    14: "XBOX",
    16: "WINDOWS_BOOT_APPLICATION",
}

DATA_DIRECTORY_NAMES: tuple[str, ...] = (
    "export_table",             # 0 (#1)
    "import_table",             # 1 (#2 / Import Directory Table #1 in 0-based)
    "resource_table",           # 2
    "exception_table",          # 3
    "certificate_table",        # 4
    "base_relocation_table",    # 5
    "debug",                    # 6
    "architecture",             # 7
    "global_ptr",               # 8
    "tls_table",                # 9
    "load_config_table",        # 10
    "bound_import",             # 11
    "iat",                      # 12
    "delay_import_descriptor",  # 13
    "clr_runtime_header",       # 14 (Data Directory #15)
    "reserved",                 # 15
)

DATA_DIR_IMPORT_INDEX = 1
DATA_DIR_RESOURCE_INDEX = 2
DATA_DIR_DELAY_IMPORT_INDEX = 13
DATA_DIR_CLR_INDEX = 14

KERNEL_DRIVER_IMPORTS = frozenset(
    {
        "ntoskrnl.exe",
        "hal.dll",
        "fltmgr.sys",
        "ndis.sys",
        "ksecdd.sys",
        "ci.dll",
        "win32k.sys",
        "win32kbase.sys",
        "win32kfull.sys",
        "storport.sys",
        "classpnp.sys",
        "wdfloader.sys",
        "wdfldr.sys",
        "dxgkrnl.sys",
        "tcpip.sys",
        "netio.sys",
    }
)

KERNEL_ANTITAMPER_SIGNATURES: tuple[tuple[bytes, str], ...] = (
    (b"nProtect GameGuard", "nprotect_gameguard"),
    (b"npggNT.des", "nprotect_gameguard"),
    (b"AhnLab Safe Transaction", "ahnlab_astx"),
    (b"TouchEn nxKey", "touchen_nxkey"),
    (b"vgk.sys", "riot_vanguard"),
    (b"BEDaisy.sys", "battleye_kernel"),
    (b"EasyAntiCheat.sys", "easyanticheat_kernel"),
    (b"xhunter1.sys", "xigncode_kernel"),
    (b"KordelKernelAntiTamper", "kernel_antitamper"),
)

INSTALLER_SIGNATURES: tuple[tuple[bytes, str], ...] = (
    (b"\xef\xbe\xad\xdeNullsoftInst", "nsis"),
    (b"Nullsoft.NSIS.exehead", "nsis"),
    (b"NullsoftInst", "nsis"),
    (b"Inno Setup Setup Data", "inno_setup"),
    (b"Inno Setup Messages", "inno_setup"),
    (b"MEI\x0c\x0b\x0a\x0b\x0e", "pyinstaller"),
    (b"Launch4j", "launch4j"),
    (b"7z\xbc\xaf\x27\x1c", "7zip_sfx"),
)

VC_RUNTIME_DLLS = frozenset(
    {
        "vcruntime140.dll",
        "vcruntime140_1.dll",
        "msvcp140.dll",
        "msvcp140_1.dll",
        "msvcp140_2.dll",
        "concrt140.dll",
        "vccorlib140.dll",
        "ucrtbase.dll",
    }
)

DXVK_DLLS = frozenset(
    {
        "d3d9.dll",
        "d3d10.dll",
        "d3d10_1.dll",
        "d3d10core.dll",
        "d3d11.dll",
        "dxgi.dll",
    }
)

VKD3D_DLLS = frozenset({"d3d12.dll", "d3d12core.dll"})

CJK_FONT_TRIGGER_DLLS = frozenset({"imm32.dll", "usp10.dll"})

KOREAN_FONT_SUBSTITUTES: tuple[tuple[str, str], ...] = (
    ("Malgun Gothic", "Noto Sans CJK KR"),
    ("Malgun Gothic Bold", "Noto Sans CJK KR"),
    ("맑은 고딕", "Noto Sans CJK KR"),
    ("Gulim", "Noto Sans CJK KR"),
    ("굴림", "Noto Sans CJK KR"),
    ("GulimChe", "Noto Sans Mono CJK KR"),
    ("Dotum", "Noto Sans CJK KR"),
    ("돋움", "Noto Sans CJK KR"),
    ("Batang", "Noto Serif CJK KR"),
    ("바탕", "Noto Serif CJK KR"),
    ("Gungsuh", "Noto Serif CJK KR"),
    ("궁서", "Noto Serif CJK KR"),
    ("MS Shell Dlg", "Noto Sans CJK KR"),
    ("MS Shell Dlg 2", "Noto Sans CJK KR"),
    ("Tahoma", "Noto Sans CJK KR"),
)

APP_ID_RE = re.compile(r"^[a-z0-9][a-z0-9_-]{1,62}$")
WINDOWS_DRIVE_RE = re.compile(r"^[A-Za-z]:")
HANGUL_UTF8_RE = re.compile(r"[\uac00-\ud7a3]{2,}")

SENSITIVE_UNSET_VARS: tuple[str, ...] = (
    "KORDEL_LEDGER_PATH",
    "KORDEL_SEAL_SECRET",
    "KORDEL_KEYCHAIN_TOKEN",
    "KORDEL_WITNESS_PATH",
    "SALLIM_DB_PATH",
    "SALLIM_LEDGER_PATH",
    "SALLIM_SEAL_SECRET",
    "OPENAI_API_KEY",
    "ANTHROPIC_API_KEY",
    "GEMINI_API_KEY",
    "AWS_SECRET_ACCESS_KEY",
)

EXE_REPACKAGER_ERROR_CATALOG: dict[str, tuple[str, str, list[str], str]] = {
    "EXE_INVALID_PE": (
        "유효한 Windows PE(MZ/PE\\0\\0) 실행 파일이 아니거나 헤더가 손상되었습니다.",
        "정상적인 Windows .exe 파일을 지정한 뒤 다시 inspect를 실행하세요.",
        ["kordel_install_app"],
        "after_fix",
    ),
    "EXE_ARCHIVE_TRAVERSAL_BLOCKED": (
        "내장 아카이브(ZIP/ASAR)에서 경로 탈출(ZipSlip/AsarSlip) 또는 심볼릭 링크가 감지되어 차단했습니다.",
        "신뢰할 수 있는 공식 배포본인지 확인하세요. 경로 탈출 시도는 절대 해제할 수 없습니다.",
        ["kordel_install_app"],
        "never",
    ),
    "EXE_PAYLOAD_LIMIT_EXCEEDED": (
        "내장 페이로드 크기, 파일 수 또는 압축 비율이 안전 상한을 초과해 차단했습니다(압축 폭탄 방어).",
        "비정상 대용량/압축 폭탄 아카이브 여부를 확인하세요.",
        ["kordel_install_app"],
        "never",
    ),
    "EXE_SEAL_REQUIRED": (
        "R3 등급 앱 설치에는 주인의 네이티브 도장(Seal) 승인이 필수입니다.",
        "propose_install로 결재 카드를 생성한 뒤 주인이 도장을 찍을 때까지 기다리세요.",
        ["kordel_install_app"],
        "after_owner_action",
    ),
    "EXE_SEAL_INVALID": (
        "도장 서명(seal_proof)이 위조되었거나, 카드 내용과 불일치하거나, 이미 소비/무효화되었습니다.",
        "새 설치 결재 카드를 생성해 주인의 새 도장을 받으세요.",
        ["kordel_install_app"],
        "after_owner_action",
    ),
    "EXE_SEAL_EXPIRED": (
        "R3 도장 유효시간(10분)이 만료되어 설치를 중단했습니다.",
        "새 결재 카드로 주인의 도장을 다시 받으세요.",
        ["kordel_install_app"],
        "after_owner_action",
    ),
    "EXE_WITNESS_DUPLICATE_BLOCKED": (
        "독립 증인(Independent Witness) CAS에 이미 선점된 설치 슬롯입니다(중복·재실행 차단).",
        "기존 설치 상태를 list로 확인한 뒤 필요 시 새 occurrence 슬롯으로 재제안하세요.",
        ["kordel_install_app"],
        "after_fix",
    ),
    "EXE_UNSAFE_APP_ID": (
        "앱 식별자(app_id)에 허용되지 않은 문자나 경로 구분자가 포함되어 있습니다.",
        "영소문자·숫자·하이픈·언더스코어(2~63자) 형식의 안전한 app_id를 지정하세요.",
        ["kordel_install_app"],
        "after_fix",
    ),
    "EXE_APP_ALREADY_INSTALLED": (
        "동일한 app_id가 이미 설치되어 있습니다.",
        "기존 앱을 먼저 제거(uninstall)하거나 다른 app_id를 지정하세요.",
        ["kordel_install_app"],
        "after_fix",
    ),
    "EXE_APP_NOT_FOUND": (
        "지정한 app_id가 설치 목록에 없습니다.",
        "list 액션으로 현재 설치된 앱 목록을 확인하세요.",
        ["kordel_install_app"],
        "after_fix",
    ),
    "EXE_SANDBOX_VIOLATION": (
        "격리 홈 또는 실행 래퍼 구성이 코델 장부/키체인 보호 경계를 침범했습니다.",
        "코델 장부·키체인 외부의 독립 설치 루트를 사용하세요.",
        ["kordel_install_app"],
        "after_fix",
    ),
    "EXE_REPACKAGE_FAILED": (
        "리패키징 번들 생성 중 오류가 발생했습니다.",
        "오류 상세 정보를 확인하고 원본 파일 무결성을 검증하세요.",
        ["kordel_install_app"],
        "after_fix",
    ),
}

KORDEL_INSTALL_APP_TOOL_DEFINITION: dict[str, Any] = {
    "name": "kordel_install_app",
    "description": (
        "Windows .exe 설치 파일·실행 파일을 비실행 정적 해부(PE32/PE32+, ASAR, JAR, CLR, "
        "DLL Import, 커널 드라이버)하고, 최적의 3단 리눅스/호스트 패키징 전략"
        "(Tier 1 네이티브 변환 / Tier 2 격리 Wine Bottle / Tier 3 KVM·WinApps 위임)을 "
        "판별해 R3 도장 승인 후 안전하게 설치·조회·제거합니다."
    ),
    "inputSchema": {
        "type": "object",
        "additionalProperties": False,
        "required": ["action"],
        "properties": {
            "action": {
                "type": "string",
                "enum": ["inspect", "propose_install", "list", "propose_uninstall"],
                "description": (
                    "inspect: 비실행 정적 해부 및 3단 전략 추천 / "
                    "propose_install: R3 도장 결재 카드(verb='system.install_app') 생성 / "
                    "list: 설치된 앱 목록 조회 / "
                    "propose_uninstall: 설치된 앱 완전 제거 초안 생성"
                ),
            },
            "exe_path": {
                "type": "string",
                "description": "분석하거나 설치 제안할 Windows .exe 파일 절대 경로 (inspect, propose_install 필수)",
            },
            "app_id": {
                "type": "string",
                "pattern": "^[a-z0-9][a-z0-9_-]{1,62}$",
                "description": "설치/제거할 앱 식별자 (영소문자/숫자/-/_)",
            },
            "display_name": {
                "type": "string",
                "description": "Freedesktop .desktop 메뉴에 표시할 앱 이름",
            },
            "matter_id": {
                "type": "string",
                "description": "코델 장부 안건(matter) ID (기본값: 'system-apps')",
            },
            "occurrence": {
                "type": "string",
                "description": "중복 설치 방지를 위한 슬롯 회차 식별자",
            },
        },
    },
}


class ExeRepackageRefusal(Exception):
    """결정론적 안전 정책·검증 거절 예외."""

    def __init__(
        self,
        code: str,
        detail: str = "",
        extra: Optional[dict[str, Any]] = None,
    ) -> None:
        meta = EXE_REPACKAGER_ERROR_CATALOG.get(
            code,
            ("알 수 없는 리패키징 오류", "상세 로그를 확인하세요.", ["kordel_install_app"], "after_fix"),
        )
        self.code = code
        self.message = meta[0]
        self.remediation = meta[1]
        self.allowed_tools = list(meta[2])
        self.retry = meta[3]
        self.detail = detail
        self.extra = dict(extra or {})
        super().__init__(f"[{code}] {self.message}" + (f": {detail}" if detail else ""))

    def to_dict(self) -> dict[str, Any]:
        return {
            "ok": False,
            "code": self.code,
            "message": self.message,
            "detail": self.detail,
            "remediation": self.remediation,
            "allowed_tools": self.allowed_tools,
            "retry": self.retry,
            "extra": self.extra,
        }


# ---------------------------------------------------------------------------
# 1. 안전 한계 및 경로·아카이브 방어 유틸리티
# ---------------------------------------------------------------------------

@dataclass(frozen=True)
class SafetyLimits:
    max_single_file_bytes: int = 64 * 1024 * 1024   # 64 MiB
    max_total_bytes: int = 256 * 1024 * 1024        # 256 MiB
    max_file_count: int = 4096
    max_compression_ratio: float = 100.0
    max_asar_header_bytes: int = 16 * 1024 * 1024   # 16 MiB
    max_directory_depth: int = 32


def sanitize_app_id(raw: str) -> str:
    """안전한 app_id 검증 (경로 탈출 및 셸 메타문자 원천 차단)."""
    if not isinstance(raw, str):
        raise ExeRepackageRefusal("EXE_UNSAFE_APP_ID", "app_id must be a string")
    candidate = raw.strip().lower()
    if not APP_ID_RE.match(candidate):
        raise ExeRepackageRefusal(
            "EXE_UNSAFE_APP_ID",
            f"invalid app_id={raw!r}; expected pattern {APP_ID_RE.pattern}",
        )
    return candidate


def derive_app_id(name: str) -> str:
    """파일명 또는 package.json name으로부터 안전한 app_id 유도."""
    base = re.sub(r"[^a-z0-9_-]+", "-", name.lower()).strip("-_")
    if len(base) < 2:
        base = f"app-{hashlib.sha256(name.encode('utf-8')).hexdigest()[:8]}"
    base = base[:62].rstrip("-_")
    if not base[0].isalnum():
        base = f"a{base}"
    return sanitize_app_id(base)


def sanitize_desktop_value(value: str) -> str:
    """Freedesktop .desktop 필드 내 개행/제어문자 인젝션 차단."""
    cleaned = re.sub(r"[\r\n\x00-\x1f\x7f]+", " ", str(value)).strip()
    return cleaned or "Kordel App"


def validate_archive_member_path(
    member_path: str,
    dest_root: Path,
    *,
    is_symlink: bool = False,
    max_depth: int = 32,
) -> Path:
    """ZipSlip / AsarSlip / 심볼릭 링크 탈출 100% 결정론 차단."""
    if is_symlink:
        raise ExeRepackageRefusal(
            "EXE_ARCHIVE_TRAVERSAL_BLOCKED",
            f"symlink entry blocked in archive: {member_path!r}",
        )
    if not isinstance(member_path, str) or not member_path:
        raise ExeRepackageRefusal(
            "EXE_ARCHIVE_TRAVERSAL_BLOCKED",
            "empty archive member path",
        )
    if "\x00" in member_path or any(ord(ch) < 32 for ch in member_path):
        raise ExeRepackageRefusal(
            "EXE_ARCHIVE_TRAVERSAL_BLOCKED",
            f"control character in archive path: {member_path!r}",
        )
    if member_path.startswith(("/", "\\")) or WINDOWS_DRIVE_RE.match(member_path):
        raise ExeRepackageRefusal(
            "EXE_ARCHIVE_TRAVERSAL_BLOCKED",
            f"absolute or drive-qualified path blocked: {member_path!r}",
        )
    normalized = member_path.replace("\\", "/")
    raw_parts = [p for p in normalized.split("/") if p != ""]
    if not raw_parts:
        raise ExeRepackageRefusal(
            "EXE_ARCHIVE_TRAVERSAL_BLOCKED",
            f"empty normalized archive path: {member_path!r}",
        )
    if len(raw_parts) > max_depth:
        raise ExeRepackageRefusal(
            "EXE_PAYLOAD_LIMIT_EXCEEDED",
            f"directory depth {len(raw_parts)} exceeds limit {max_depth}: {member_path!r}",
        )
    for part in raw_parts:
        if part in (".", "..") or WINDOWS_DRIVE_RE.match(part):
            raise ExeRepackageRefusal(
                "EXE_ARCHIVE_TRAVERSAL_BLOCKED",
                f"traversal segment {part!r} blocked in {member_path!r}",
            )

    root_resolved = dest_root.resolve()
    candidate = (root_resolved / Path(*raw_parts)).resolve()
    try:
        candidate.relative_to(root_resolved)
    except ValueError as exc:
        raise ExeRepackageRefusal(
            "EXE_ARCHIVE_TRAVERSAL_BLOCKED",
            f"resolved path escapes destination root: {member_path!r}",
        ) from exc
    if candidate == root_resolved:
        raise ExeRepackageRefusal(
            "EXE_ARCHIVE_TRAVERSAL_BLOCKED",
            f"archive member resolves to root itself: {member_path!r}",
        )
    return candidate


def _canonical_json_bytes(obj: Any) -> bytes:
    return json.dumps(obj, ensure_ascii=False, sort_keys=True, separators=(",", ":")).encode("utf-8")


def _sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as fh:
        while True:
            chunk = fh.read(1024 * 1024)
            if not chunk:
                break
            h.update(chunk)
    return h.hexdigest()


# ---------------------------------------------------------------------------
# 2. 순수 파이썬 Windows PE32 / PE32+ & 오버레이 정적 해부기
# ---------------------------------------------------------------------------

@dataclass(frozen=True)
class DataDirectoryEntry:
    index: int
    name: str
    rva: int
    size: int


@dataclass(frozen=True)
class SectionInfo:
    name: str
    virtual_size: int
    virtual_address: int
    size_of_raw_data: int
    pointer_to_raw_data: int
    characteristics: int


@dataclass(frozen=True)
class AsarAnatomy:
    source: str  # "overlay" | "zip_member"
    offset: int
    zip_member_name: str
    header_size: int
    data_offset: int
    file_count: int
    package_name: str
    package_version: str
    package_main: str
    top_entries: tuple[str, ...]
    has_traversal_risk: bool = False
    traversal_detail: str = ""
    has_limit_risk: bool = False
    limit_detail: str = ""


@dataclass(frozen=True)
class JarAnatomy:
    overlay_offset: int
    jar_size: int
    main_class: str
    manifest_attributes: dict[str, str]
    class_file_count: int
    entry_count: int


@dataclass(frozen=True)
class ExeAnatomy:
    path: str
    file_name: str
    file_size: int
    sha256: str
    pe_format: str                        # "PE32" | "PE32+"
    machine: str                          # "x86" | "x64" | "ARM64" | ...
    machine_raw: int
    subsystem: str                        # "WINDOWS_GUI" | "WINDOWS_CUI" | "NATIVE" | ...
    subsystem_raw: int
    is_dll: bool
    e_lfanew: int
    entry_point_rva: int
    image_base: int
    size_of_headers: int
    sections: tuple[SectionInfo, ...]
    data_directories: tuple[DataDirectoryEntry, ...]
    imported_dlls: tuple[str, ...]
    imported_symbols: dict[str, tuple[str, ...]]
    is_dotnet_cil: bool
    clr_runtime_version: str
    clr_flags: int
    clr_metadata_valid: bool
    pe_image_end: int
    overlay_offset: int
    overlay_size: int
    installer_signatures: tuple[str, ...]
    has_zip_overlay: bool
    zip_overlay_offset: Optional[int]
    asar: Optional[AsarAnatomy]
    jar: Optional[JarAnatomy]
    korean_hints: tuple[str, ...]
    kernel_drivers: tuple[str, ...]
    kernel_antitamper: tuple[str, ...]
    recommended_strategy: str             # "native_repackage" | "wine_bottle" | "kvm_winapps_seamless"
    recommended_sub_strategy: str         # "electron_asar" | "jvm_jar" | "dotnet_cil" | "wine_win64" | "wine_win32" | "kvm_winapps_seamless"
    recommended_dependencies: tuple[str, ...]
    strategy_reasons: tuple[str, ...]

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


def rva_to_file_offset(
    rva: int,
    sections: tuple[SectionInfo, ...],
    *,
    size_of_headers: int = 0,
    file_size: int = 0,
) -> Optional[int]:
    """PE RVA를 실제 파일 오프셋으로 변환한다."""
    if rva <= 0:
        return None
    for sec in sections:
        span = max(sec.virtual_size, sec.size_of_raw_data)
        if span == 0:
            continue
        if sec.virtual_address <= rva < sec.virtual_address + span:
            delta = rva - sec.virtual_address
            if delta >= sec.size_of_raw_data:
                return None
            file_off = sec.pointer_to_raw_data + delta
            if file_size and file_off >= file_size:
                return None
            return file_off
    if size_of_headers and rva < size_of_headers:
        if not file_size or rva < file_size:
            return rva
    return None


def _read_c_string(data: bytes, offset: int, max_len: int = 512) -> str:
    if offset < 0 or offset >= len(data):
        return ""
    end = data.find(b"\x00", offset, min(len(data), offset + max_len))
    if end == -1:
        end = min(len(data), offset + max_len)
    return data[offset:end].decode("ascii", errors="replace").strip()


def _parse_imports(
    data: bytes,
    pe_format: str,
    sections: tuple[SectionInfo, ...],
    data_dirs: tuple[DataDirectoryEntry, ...],
    size_of_headers: int,
) -> tuple[tuple[str, ...], dict[str, tuple[str, ...]]]:
    """Import Directory Table (#1) + Delay-Load Import Table (#13)을 RVA 매핑으로 순회한다."""
    file_size = len(data)
    dll_order: list[str] = []
    dll_seen: set[str] = set()
    symbols_map: dict[str, list[str]] = {}

    is_pe32_plus = pe_format == "PE32+"
    thunk_fmt = "<Q" if is_pe32_plus else "<I"
    thunk_size = 8 if is_pe32_plus else 4
    ordinal_flag = (1 << 63) if is_pe32_plus else (1 << 31)

    def _add_dll(name: str) -> str:
        clean = name.strip()
        low = clean.lower()
        if low and low not in dll_seen:
            dll_seen.add(low)
            dll_order.append(low)
            symbols_map.setdefault(low, [])
        return low

    # 1) Standard Import Directory Table (index 1)
    if len(data_dirs) > DATA_DIR_IMPORT_INDEX:
        imp_dir = data_dirs[DATA_DIR_IMPORT_INDEX]
        if imp_dir.rva != 0:
            imp_off = rva_to_file_offset(
                imp_dir.rva, sections, size_of_headers=size_of_headers, file_size=file_size
            )
            if imp_off is not None:
                cursor = imp_off
                max_descriptors = 2048
                for _ in range(max_descriptors):
                    if cursor + 20 > file_size:
                        break
                    orig_first_thunk, ts, fwd_chain, name_rva, first_thunk = struct.unpack_from(
                        "<IIIII", data, cursor
                    )
                    cursor += 20
                    if (orig_first_thunk, ts, fwd_chain, name_rva, first_thunk) == (0, 0, 0, 0, 0):
                        break
                    name_off = rva_to_file_offset(
                        name_rva, sections, size_of_headers=size_of_headers, file_size=file_size
                    )
                    if name_off is None:
                        continue
                    dll_name = _read_c_string(data, name_off)
                    if not dll_name:
                        continue
                    low = _add_dll(dll_name)

                    # Parse ILT (OriginalFirstThunk) or fallback to IAT (FirstThunk)
                    thunk_rva = orig_first_thunk or first_thunk
                    if thunk_rva:
                        thunk_off = rva_to_file_offset(
                            thunk_rva, sections, size_of_headers=size_of_headers, file_size=file_size
                        )
                        if thunk_off is not None:
                            t_cursor = thunk_off
                            for _ in range(4096):
                                if t_cursor + thunk_size > file_size:
                                    break
                                (entry_val,) = struct.unpack_from(thunk_fmt, data, t_cursor)
                                t_cursor += thunk_size
                                if entry_val == 0:
                                    break
                                if entry_val & ordinal_flag:
                                    ord_num = entry_val & 0xFFFF
                                    symbols_map[low].append(f"#{ord_num}")
                                else:
                                    ibn_off = rva_to_file_offset(
                                        int(entry_val & 0x7FFFFFFF),
                                        sections,
                                        size_of_headers=size_of_headers,
                                        file_size=file_size,
                                    )
                                    if ibn_off is not None and ibn_off + 2 < file_size:
                                        fn_name = _read_c_string(data, ibn_off + 2)
                                        if fn_name:
                                            symbols_map[low].append(fn_name)

    # 2) Delay-Load Import Table (index 13)
    if len(data_dirs) > DATA_DIR_DELAY_IMPORT_INDEX:
        delay_dir = data_dirs[DATA_DIR_DELAY_IMPORT_INDEX]
        if delay_dir.rva != 0:
            delay_off = rva_to_file_offset(
                delay_dir.rva, sections, size_of_headers=size_of_headers, file_size=file_size
            )
            if delay_off is not None:
                cursor = delay_off
                for _ in range(1024):
                    if cursor + 32 > file_size:
                        break
                    fields = struct.unpack_from("<IIIIIIII", data, cursor)
                    cursor += 32
                    if all(v == 0 for v in fields):
                        break
                    name_rva = fields[1]
                    name_off = rva_to_file_offset(
                        name_rva, sections, size_of_headers=size_of_headers, file_size=file_size
                    )
                    if name_off is not None:
                        dll_name = _read_c_string(data, name_off)
                        if dll_name:
                            _add_dll(dll_name)

    return tuple(dll_order), {k: tuple(v) for k, v in symbols_map.items()}


def _parse_clr_header(
    data: bytes,
    sections: tuple[SectionInfo, ...],
    data_dirs: tuple[DataDirectoryEntry, ...],
    size_of_headers: int,
    imported_dlls: tuple[str, ...],
) -> tuple[bool, str, int, bool]:
    """Data Directory #15 (index 14: CLR Runtime Header) 파싱."""
    if len(data_dirs) <= DATA_DIR_CLR_INDEX:
        return False, "", 0, False
    clr_dir = data_dirs[DATA_DIR_CLR_INDEX]
    if clr_dir.rva == 0 or clr_dir.size < 72:
        return False, "", 0, False
    clr_off = rva_to_file_offset(
        clr_dir.rva, sections, size_of_headers=size_of_headers, file_size=len(data)
    )
    if clr_off is None or clr_off + 72 > len(data):
        # CLR directory exists even if truncated/packed
        return ("mscoree.dll" in imported_dlls), "", 0, False

    cb, major_ver, minor_ver, meta_rva, meta_size, flags = struct.unpack_from(
        "<IHHIII", data, clr_off
    )
    if cb < 72:
        return False, "", 0, False
    meta_valid = False
    if meta_rva != 0 and meta_size >= 4:
        meta_off = rva_to_file_offset(
            meta_rva, sections, size_of_headers=size_of_headers, file_size=len(data)
        )
        if meta_off is not None and meta_off + 4 <= len(data):
            meta_valid = data[meta_off : meta_off + 4] == b"BSJB"
    return True, f"{major_ver}.{minor_ver}", flags, meta_valid


# ---------------------------------------------------------------------------
# 2.1 순수 파이썬 Chromium ASAR 파서 & 안전 언패커
# ---------------------------------------------------------------------------

@dataclass(frozen=True)
class ParsedAsarHeader:
    asar_offset: int
    header_pickle_size: int
    data_offset: int
    header_tree: dict[str, Any]


def parse_asar_header(
    buf: bytes,
    offset: int = 0,
    *,
    limits: SafetyLimits = SafetyLimits(),
) -> Optional[ParsedAsarHeader]:
    """Chromium Pickle 기반 ASAR 헤더를 순수 파이썬으로 파싱한다.

    ASAR 바이너리 구조:
      [0..4)   uint32 LE: pickle1 payload size (항상 4)
      [4..8)   uint32 LE: header_pickle_size (pickle2 전체 바이트 길이)
      [8..12)  uint32 LE: pickle2 payload size (header_pickle_size - 4)
      [12..16) uint32 LE: json_byte_length
      [16..16+json_byte_length): UTF-8 JSON ({"files": {...}}) + 4바이트 정렬 패딩
      [8 + header_pickle_size ..): 연속 파일 데이터 블록
    """
    if offset < 0 or offset + 16 > len(buf):
        return None
    p1_size, header_pickle_size, p2_payload_size, json_len = struct.unpack_from(
        "<IIII", buf, offset
    )
    if p1_size != 4:
        return None
    if header_pickle_size < 8 or header_pickle_size > limits.max_asar_header_bytes:
        return None
    if p2_payload_size + 4 != header_pickle_size:
        return None
    if json_len == 0 or json_len > p2_payload_size - 4:
        return None
    data_offset = offset + 8 + header_pickle_size
    if data_offset > len(buf):
        return None
    raw_json = buf[offset + 16 : offset + 16 + json_len]
    try:
        tree = json.loads(raw_json.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError):
        return None
    if not isinstance(tree, dict) or not isinstance(tree.get("files"), dict):
        return None
    return ParsedAsarHeader(
        asar_offset=offset,
        header_pickle_size=header_pickle_size,
        data_offset=data_offset,
        header_tree=tree,
    )


def _walk_asar_entries(
    files_dict: dict[str, Any],
    prefix: str = "",
    depth: int = 0,
    max_depth: int = 32,
) -> list[tuple[str, dict[str, Any]]]:
    """ASAR 트리를 순회해 (상대경로, 메타딕트) 목록을 반환한다."""
    if depth > max_depth:
        raise ExeRepackageRefusal(
            "EXE_PAYLOAD_LIMIT_EXCEEDED",
            f"ASAR directory depth exceeded {max_depth}",
        )
    entries: list[tuple[str, dict[str, Any]]] = []
    for name, meta in files_dict.items():
        if not isinstance(name, str) or not isinstance(meta, dict):
            raise ExeRepackageRefusal("EXE_REPACKAGE_FAILED", "malformed ASAR directory node")
        rel = f"{prefix}/{name}" if prefix else name
        if "files" in meta and isinstance(meta["files"], dict):
            entries.extend(_walk_asar_entries(meta["files"], rel, depth + 1, max_depth))
        else:
            entries.append((rel, meta))
    return entries


def extract_asar_bytes_safely(
    asar_buf: bytes,
    dest_root: Path,
    *,
    offset: int = 0,
    limits: SafetyLimits = SafetyLimits(),
) -> list[Path]:
    """ASAR 바이트에서 모든 파일을 AsarSlip/심볼릭링크/폭탄 방어 하에 안전 추출한다."""
    parsed = parse_asar_header(asar_buf, offset=offset, limits=limits)
    if parsed is None:
        raise ExeRepackageRefusal("EXE_REPACKAGE_FAILED", "invalid Chromium ASAR header")

    entries = _walk_asar_entries(parsed.header_tree["files"], max_depth=limits.max_directory_depth)
    if len(entries) > limits.max_file_count:
        raise ExeRepackageRefusal(
            "EXE_PAYLOAD_LIMIT_EXCEEDED",
            f"ASAR file count {len(entries)} exceeds limit {limits.max_file_count}",
        )

    dest_root.mkdir(parents=True, exist_ok=True)
    # 1단계: 모든 엔트리를 추출 전 사전 검증 (부분 탈출 방지)
    planned: list[tuple[Path, int, int]] = []
    total_bytes = 0
    for rel_path, meta in entries:
        is_symlink = "link" in meta
        target_path = validate_archive_member_path(
            rel_path, dest_root, is_symlink=is_symlink, max_depth=limits.max_directory_depth
        )
        if meta.get("unpacked"):
            continue
        size_raw = meta.get("size")
        offset_raw = meta.get("offset")
        if not isinstance(size_raw, int) or size_raw < 0:
            raise ExeRepackageRefusal("EXE_REPACKAGE_FAILED", f"invalid ASAR file size for {rel_path}")
        if size_raw > limits.max_single_file_bytes:
            raise ExeRepackageRefusal(
                "EXE_PAYLOAD_LIMIT_EXCEEDED",
                f"ASAR file {rel_path} size {size_raw} exceeds {limits.max_single_file_bytes}",
            )
        total_bytes += size_raw
        if total_bytes > limits.max_total_bytes:
            raise ExeRepackageRefusal(
                "EXE_PAYLOAD_LIMIT_EXCEEDED",
                f"ASAR total size {total_bytes} exceeds {limits.max_total_bytes}",
            )
        try:
            rel_off = int(offset_raw)
        except (TypeError, ValueError) as exc:
            raise ExeRepackageRefusal(
                "EXE_REPACKAGE_FAILED", f"invalid ASAR offset for {rel_path}"
            ) from exc
        if rel_off < 0:
            raise ExeRepackageRefusal("EXE_REPACKAGE_FAILED", f"negative ASAR offset for {rel_path}")
        abs_start = parsed.data_offset + rel_off
        abs_end = abs_start + size_raw
        if abs_end > len(asar_buf):
            raise ExeRepackageRefusal(
                "EXE_REPACKAGE_FAILED",
                f"ASAR member {rel_path} slice [{abs_start}:{abs_end}] out of bounds ({len(asar_buf)})",
            )
        planned.append((target_path, abs_start, abs_end))

    # 2단계: 검증 완료된 파일만 기록
    extracted: list[Path] = []
    for target_path, abs_start, abs_end in planned:
        target_path.parent.mkdir(parents=True, exist_ok=True)
        target_path.write_bytes(asar_buf[abs_start:abs_end])
        extracted.append(target_path)
    return extracted


def _read_asar_member_bytes(parsed: ParsedAsarHeader, buf: bytes, member_rel: str) -> Optional[bytes]:
    parts = [p for p in member_rel.split("/") if p]
    node: Any = parsed.header_tree
    for p in parts:
        if not isinstance(node, dict) or not isinstance(node.get("files"), dict):
            return None
        node = node["files"].get(p)
        if node is None:
            return None
    if not isinstance(node, dict) or "offset" not in node or "size" not in node:
        return None
    try:
        off = parsed.data_offset + int(node["offset"])
        sz = int(node["size"])
    except (TypeError, ValueError):
        return None
    if off < parsed.data_offset or sz < 0 or off + sz > len(buf):
        return None
    return buf[off : off + sz]


def _inspect_asar_buffer(
    buf: bytes,
    offset: int,
    *,
    source: str,
    zip_member_name: str = "",
    limits: SafetyLimits = SafetyLimits(),
) -> Optional[AsarAnatomy]:
    parsed = parse_asar_header(buf, offset=offset, limits=limits)
    if parsed is None:
        return None

    has_risk = False
    risk_detail = ""
    has_limit_risk = False
    limit_detail = ""
    dummy_root = Path("/__kordel_asar_check__")
    file_count = 0
    try:
        entries = _walk_asar_entries(parsed.header_tree["files"], max_depth=limits.max_directory_depth)
        file_count = len(entries)
        if file_count > limits.max_file_count:
            has_limit_risk = True
            limit_detail = f"ASAR file count {file_count} exceeds limit {limits.max_file_count}"
        total_declared = 0
        for rel_path, meta in entries:
            try:
                validate_archive_member_path(
                    rel_path,
                    dummy_root,
                    is_symlink=("link" in meta),
                    max_depth=limits.max_directory_depth,
                )
            except ExeRepackageRefusal as exc:
                if exc.code == "EXE_PAYLOAD_LIMIT_EXCEEDED":
                    has_limit_risk = True
                    limit_detail = exc.detail
                else:
                    has_risk = True
                    risk_detail = exc.detail
                break
            sz = meta.get("size", 0)
            if isinstance(sz, int) and sz > 0:
                if sz > limits.max_single_file_bytes:
                    has_limit_risk = True
                    limit_detail = f"ASAR file {rel_path} size {sz} exceeds {limits.max_single_file_bytes}"
                    break
                total_declared += sz
                if total_declared > limits.max_total_bytes:
                    has_limit_risk = True
                    limit_detail = f"ASAR total size {total_declared} exceeds {limits.max_total_bytes}"
                    break
    except ExeRepackageRefusal as exc:
        if exc.code == "EXE_PAYLOAD_LIMIT_EXCEEDED":
            has_limit_risk = True
            limit_detail = exc.detail
        else:
            has_risk = True
            risk_detail = exc.detail

    pkg_name = ""
    pkg_version = ""
    pkg_main = ""
    pkg_raw = _read_asar_member_bytes(parsed, buf, "package.json")
    if pkg_raw is not None and len(pkg_raw) <= 1024 * 1024:
        try:
            pkg = json.loads(pkg_raw.decode("utf-8"))
            if isinstance(pkg, dict):
                pkg_name = str(pkg.get("name") or "")
                pkg_version = str(pkg.get("version") or "")
                pkg_main = str(pkg.get("main") or "")
        except (UnicodeDecodeError, json.JSONDecodeError):
            pass

    top_entries = tuple(sorted(parsed.header_tree["files"].keys())[:24])
    return AsarAnatomy(
        source=source,
        offset=offset,
        zip_member_name=zip_member_name,
        header_size=parsed.header_pickle_size,
        data_offset=parsed.data_offset,
        file_count=file_count,
        package_name=pkg_name,
        package_version=pkg_version,
        package_main=pkg_main,
        top_entries=top_entries,
        has_traversal_risk=has_risk,
        traversal_detail=risk_detail,
        has_limit_risk=has_limit_risk,
        limit_detail=limit_detail,
    )


def _find_asar_in_bytes(
    data: bytes,
    start_offset: int,
    *,
    limits: SafetyLimits = SafetyLimits(),
) -> Optional[AsarAnatomy]:
    """PE 오버레이(또는 지정 범위)에서 Chromium ASAR 아카이브를 탐지한다."""
    if start_offset < len(data):
        direct = _inspect_asar_buffer(data, start_offset, source="overlay", limits=limits)
        if direct is not None:
            return direct
    # 오버레이 내부에 프리픽스 패딩/마커 뒤에 ASAR가 붙은 경우 스캔
    needle = b"\x04\x00\x00\x00"
    pos = start_offset
    scanned = 0
    while pos < len(data) and scanned < 256:
        idx = data.find(needle, pos)
        if idx == -1:
            break
        scanned += 1
        cand = _inspect_asar_buffer(data, idx, source="overlay", limits=limits)
        if cand is not None:
            return cand
        pos = idx + 4
    return None


def _is_zip_symlink(info: zipfile.ZipInfo) -> bool:
    mode = (info.external_attr >> 16) & 0o170000
    return mode == stat.S_IFLNK


def validate_zip_bytes_safely(
    zip_bytes: bytes,
    dest_root: Path,
    *,
    limits: SafetyLimits = SafetyLimits(),
) -> list[zipfile.ZipInfo]:
    """ZIP/JAR 전체 엔트리에 대해 ZipSlip, 심볼릭 링크, 압축 폭탄을 사전 검증한다."""
    try:
        zf = zipfile.ZipFile(io.BytesIO(zip_bytes), "r")
    except zipfile.BadZipFile as exc:
        raise ExeRepackageRefusal("EXE_REPACKAGE_FAILED", f"corrupt ZIP/JAR archive: {exc}") from exc

    with zf:
        infos = zf.infolist()
        if len(infos) > limits.max_file_count:
            raise ExeRepackageRefusal(
                "EXE_PAYLOAD_LIMIT_EXCEEDED",
                f"ZIP entry count {len(infos)} exceeds {limits.max_file_count}",
            )
        total_bytes = 0
        for info in infos:
            is_sym = _is_zip_symlink(info)
            if info.is_dir():
                if info.filename.strip("/"):
                    validate_archive_member_path(
                        info.filename.rstrip("/"),
                        dest_root,
                        is_symlink=is_sym,
                        max_depth=limits.max_directory_depth,
                    )
                continue
            validate_archive_member_path(
                info.filename,
                dest_root,
                is_symlink=is_sym,
                max_depth=limits.max_directory_depth,
            )
            if info.file_size > limits.max_single_file_bytes:
                raise ExeRepackageRefusal(
                    "EXE_PAYLOAD_LIMIT_EXCEEDED",
                    f"ZIP member {info.filename} declared size {info.file_size} exceeds {limits.max_single_file_bytes}",
                )
            if info.compress_size > 0 and info.file_size > 65536:
                ratio = info.file_size / float(info.compress_size)
                if ratio > limits.max_compression_ratio:
                    raise ExeRepackageRefusal(
                        "EXE_PAYLOAD_LIMIT_EXCEEDED",
                        f"ZIP member {info.filename} compression ratio {ratio:.1f}x exceeds {limits.max_compression_ratio:.1f}x",
                    )
            # 실제 스트림 읽기 검증 (위조된 file_size 헤더 방어)
            actual = 0
            with zf.open(info, "r") as stream:
                while True:
                    chunk = stream.read(65536)
                    if not chunk:
                        break
                    actual += len(chunk)
                    total_bytes += len(chunk)
                    if actual > limits.max_single_file_bytes:
                        raise ExeRepackageRefusal(
                            "EXE_PAYLOAD_LIMIT_EXCEEDED",
                            f"ZIP member {info.filename} actual size exceeds {limits.max_single_file_bytes}",
                        )
                    if total_bytes > limits.max_total_bytes:
                        raise ExeRepackageRefusal(
                            "EXE_PAYLOAD_LIMIT_EXCEEDED",
                            f"ZIP total unpacked size exceeds {limits.max_total_bytes}",
                        )
        return infos


def _read_zip_member_bounded(
    zf: zipfile.ZipFile,
    info: zipfile.ZipInfo,
    limits: SafetyLimits,
) -> bytes:
    if info.file_size > limits.max_single_file_bytes:
        raise ExeRepackageRefusal(
            "EXE_PAYLOAD_LIMIT_EXCEEDED",
            f"ZIP member {info.filename} exceeds single file limit",
        )
    if info.compress_size > 0 and info.file_size > 65536:
        ratio = info.file_size / float(info.compress_size)
        if ratio > limits.max_compression_ratio:
            raise ExeRepackageRefusal(
                "EXE_PAYLOAD_LIMIT_EXCEEDED",
                f"ZIP member {info.filename} compression ratio {ratio:.1f}x exceeds limit",
            )
    chunks: list[bytes] = []
    total = 0
    with zf.open(info, "r") as fh:
        while True:
            chunk = fh.read(65536)
            if not chunk:
                break
            total += len(chunk)
            if total > limits.max_single_file_bytes:
                raise ExeRepackageRefusal(
                    "EXE_PAYLOAD_LIMIT_EXCEEDED",
                    f"ZIP member {info.filename} streamed bytes exceed limit",
                )
            chunks.append(chunk)
    return b"".join(chunks)


def _parse_jar_manifest(raw: bytes) -> dict[str, str]:
    text = raw.decode("utf-8", errors="replace")
    # JAR manifest continuation lines start with a single space
    unfolded_lines: list[str] = []
    for line in text.replace("\r\n", "\n").replace("\r", "\n").split("\n"):
        if line.startswith(" ") and unfolded_lines:
            unfolded_lines[-1] += line[1:]
        else:
            unfolded_lines.append(line)
    attrs: dict[str, str] = {}
    for line in unfolded_lines:
        if ":" in line:
            k, v = line.split(":", 1)
            attrs[k.strip()] = v.strip()
    return attrs


def _scan_zip_overlay(
    data: bytes,
    start_offset: int,
    *,
    limits: SafetyLimits = SafetyLimits(),
) -> tuple[bool, Optional[int], Optional[JarAnatomy], Optional[AsarAnatomy]]:
    """오버레이에서 ZIP/JAR 및 ZIP 내부의 Electron app.asar를 탐지한다."""
    if start_offset >= len(data):
        return False, None, None, None
    pos = start_offset
    for _ in range(32):
        idx = data.find(b"PK\x03\x04", pos)
        if idx == -1:
            return False, None, None, None
        sliced = data[idx:]
        try:
            with zipfile.ZipFile(io.BytesIO(sliced), "r") as zf:
                infos = zf.infolist()
                names = [i.filename for i in infos]
                # 1) Check Electron ASAR inside ZIP (e.g., resources/app.asar or app.asar)
                asar_anatomy: Optional[AsarAnatomy] = None
                for info in infos:
                    norm = info.filename.replace("\\", "/").lower()
                    if norm == "app.asar" or norm.endswith("/app.asar"):
                        try:
                            asar_raw = _read_zip_member_bounded(zf, info, limits)
                            asar_anatomy = _inspect_asar_buffer(
                                asar_raw,
                                0,
                                source="zip_member",
                                zip_member_name=info.filename,
                                limits=limits,
                            )
                        except ExeRepackageRefusal:
                            asar_anatomy = None
                        break

                # 2) Check Java JAR (META-INF/MANIFEST.MF + Main-Class or .class files)
                jar_anatomy: Optional[JarAnatomy] = None
                manifest_info = None
                class_count = 0
                for info in infos:
                    low = info.filename.replace("\\", "/").lower()
                    if low == "meta-inf/manifest.mf":
                        manifest_info = info
                    elif low.endswith(".class"):
                        class_count += 1
                if manifest_info is not None or class_count > 0:
                    attrs: dict[str, str] = {}
                    if manifest_info is not None and manifest_info.file_size <= 256 * 1024:
                        try:
                            attrs = _parse_jar_manifest(_read_zip_member_bounded(zf, manifest_info, limits))
                        except ExeRepackageRefusal:
                            attrs = {}
                    main_class = attrs.get("Main-Class", "")
                    if main_class or class_count > 0:
                        jar_anatomy = JarAnatomy(
                            overlay_offset=idx,
                            jar_size=len(sliced),
                            main_class=main_class,
                            manifest_attributes=attrs,
                            class_file_count=class_count,
                            entry_count=len(names),
                        )

                return True, idx, jar_anatomy, asar_anatomy
        except zipfile.BadZipFile:
            pos = idx + 4
            continue
    return False, None, None, None


def _detect_korean_hints(
    data: bytes,
    sections: tuple[SectionInfo, ...],
    imported_dlls: tuple[str, ...],
) -> tuple[str, ...]:
    hints: list[str] = []
    for dll in imported_dlls:
        if dll in CJK_FONT_TRIGGER_DLLS:
            hints.append(f"import:{dll}")
    # .rsrc 섹션 또는 PE 본문 내 한글 UTF-16LE / UTF-8 리소스 검사
    rsrc_blobs: list[bytes] = []
    for sec in sections:
        if sec.name.lower().startswith(".rsrc") and sec.size_of_raw_data > 0:
            end = min(len(data), sec.pointer_to_raw_data + min(sec.size_of_raw_data, 2 * 1024 * 1024))
            rsrc_blobs.append(data[sec.pointer_to_raw_data:end])
    if not rsrc_blobs:
        rsrc_blobs.append(data[: min(len(data), 512 * 1024)])

    for blob in rsrc_blobs:
        # UTF-16LE Hangul syllables (U+AC00..U+D7A3)
        try:
            u16 = blob[: len(blob) - (len(blob) % 2)].decode("utf-16le", errors="ignore")
            if HANGUL_UTF8_RE.search(u16):
                hints.append("resource:hangul_utf16le")
                break
        except Exception:
            pass
        try:
            u8 = blob.decode("utf-8", errors="ignore")
            if HANGUL_UTF8_RE.search(u8):
                hints.append("resource:hangul_utf8")
                break
        except Exception:
            pass
        # Korean font names or LCID 041204b0 (ko-KR Unicode)
        if b"Malgun" in blob or b"Gulim" in blob or b"041204b0" in blob or "041204b0".encode("utf-16le") in blob:
            hints.append("resource:korean_locale_or_font")
            break
    return tuple(dict.fromkeys(hints))


def _recommend_strategy(
    *,
    pe_format: str,
    subsystem: str,
    imported_dlls: tuple[str, ...],
    is_dotnet_cil: bool,
    asar: Optional[AsarAnatomy],
    jar: Optional[JarAnatomy],
    korean_hints: tuple[str, ...],
    kernel_drivers: tuple[str, ...],
    kernel_antitamper: tuple[str, ...],
    installer_signatures: tuple[str, ...],
) -> tuple[str, str, tuple[str, ...], tuple[str, ...]]:
    """정적 해부 결과를 3단 전략(Tier 1/2/3)으로 결정론 라우팅한다."""
    # Tier 3: 커널 드라이버 / 안티탬퍼 감지 시 무조건 KVM/WinApps 위임
    if subsystem == "NATIVE" or kernel_drivers or kernel_antitamper:
        reasons: list[str] = []
        if subsystem == "NATIVE":
            reasons.append("PE Subsystem=NATIVE(커널 모드 드라이버)")
        if kernel_drivers:
            reasons.append(f"커널 드라이버 의존성 감지: {', '.join(kernel_drivers)}")
        if kernel_antitamper:
            reasons.append(f"커널 보안모듈/안티탬퍼 감지: {', '.join(kernel_antitamper)}")
        return (
            "kvm_winapps_seamless",
            "kvm_winapps_seamless",
            ("kvm_qemu", "winapps_rdp", "virtiofs_dropbox_only"),
            tuple(reasons),
        )

    # Tier 1: 진짜 리눅스 네이티브 앱 변환
    if asar is not None:
        return (
            "native_repackage",
            "electron_asar",
            ("electron_or_node_runtime",),
            (
                f"Chromium Electron ASAR 아카이브 감지 (source={asar.source}, "
                f"package={asar.package_name or 'unknown'}, main={asar.package_main or 'index.js'})",
            ),
        )
    if jar is not None:
        return (
            "native_repackage",
            "jvm_jar",
            ("openjdk_jre",),
            (
                f"내장 Java JAR 오버레이 감지 (Main-Class={jar.main_class or 'manifest'}, "
                f"classes={jar.class_file_count})",
            ),
        )
    if is_dotnet_cil:
        return (
            "native_repackage",
            "dotnet_cil",
            ("dotnet_or_mono_runtime",),
            ("PE Data Directory #15 CLR Runtime Header (.NET CIL 매니지드 바이너리) 감지",),
        )

    # Tier 2: 자동 튜닝 격리 Wine/Proton Bottle
    deps: list[str] = []
    reasons = [f"네이티브 Win32/Win64 PE({pe_format}) — 격리 Wine Bottle 자동 튜닝"]
    if installer_signatures:
        reasons.append(f"인스톨러 시그니처 감지: {', '.join(installer_signatures)}")

    dll_set = set(imported_dlls)
    if korean_hints or (dll_set & CJK_FONT_TRIGGER_DLLS):
        deps.append("cjk_korean_fonts")
        reasons.append(
            f"한글/IME 리소스 감지({', '.join(korean_hints) or 'imm32.dll'}) → Noto Sans CJK KR 대체 레지스트리 자동 생성"
        )
    if dll_set & VC_RUNTIME_DLLS:
        deps.append("vcrun2022")
        matched = sorted(dll_set & VC_RUNTIME_DLLS)
        reasons.append(f"MSVC 런타임 감지({', '.join(matched)}) → vcrun2022 프로파일 추가")
    if dll_set & DXVK_DLLS:
        deps.append("dxvk")
        matched = sorted(dll_set & DXVK_DLLS)
        reasons.append(f"DirectX 9/10/11 감지({', '.join(matched)}) → dxvk GPU 가속 프로파일 추가")
    if dll_set & VKD3D_DLLS:
        deps.append("vkd3d_proton")
        reasons.append("DirectX 12 감지 → vkd3d_proton 프로파일 추가")
    if "gdiplus.dll" in dll_set:
        deps.append("gdiplus")
    if dll_set & {"mshtml.dll", "urlmon.dll", "wininet.dll"}:
        deps.append("wine_gecko")

    sub = "wine_win64" if pe_format == "PE32+" else "wine_win32"
    return "wine_bottle", sub, tuple(deps), tuple(reasons)


def inspect_exe(
    exe_path: str | Path,
    *,
    limits: SafetyLimits = SafetyLimits(),
) -> ExeAnatomy:
    """Windows .exe를 100% 비실행 정적 파싱으로 해부한다.

    절대 subprocess로 대상 바이너리를 실행하지 않는다.
    """
    path = Path(exe_path)
    if not path.is_file():
        raise ExeRepackageRefusal("EXE_INVALID_PE", f"file not found: {path}")

    data = path.read_bytes()
    file_size = len(data)
    if file_size < 64:
        raise ExeRepackageRefusal("EXE_INVALID_PE", f"file too small ({file_size} bytes)")

    # 1) DOS Header
    if data[0:2] != b"MZ":
        raise ExeRepackageRefusal("EXE_INVALID_PE", "missing MZ DOS header signature")
    (e_lfanew,) = struct.unpack_from("<I", data, 0x3C)
    if e_lfanew < 64 or e_lfanew + 24 > file_size:
        raise ExeRepackageRefusal("EXE_INVALID_PE", f"invalid e_lfanew={e_lfanew}")

    # 2) PE Signature & COFF File Header
    if data[e_lfanew : e_lfanew + 4] != b"PE\x00\x00":
        raise ExeRepackageRefusal("EXE_INVALID_PE", f"missing PE\\0\\0 signature at 0x{e_lfanew:x}")

    (
        machine_raw,
        num_sections,
        _time_stamp,
        _sym_ptr,
        _num_syms,
        opt_header_size,
        characteristics,
    ) = struct.unpack_from("<HHIIIHH", data, e_lfanew + 4)

    opt_offset = e_lfanew + 24
    if opt_header_size < 96 or opt_offset + opt_header_size > file_size:
        raise ExeRepackageRefusal(
            "EXE_INVALID_PE", f"invalid optional header size={opt_header_size}"
        )

    # 3) Optional Header (PE32 vs PE32+)
    (opt_magic,) = struct.unpack_from("<H", data, opt_offset)
    if opt_magic == 0x010B:
        pe_format = "PE32"
        (entry_point_rva,) = struct.unpack_from("<I", data, opt_offset + 16)
        (image_base,) = struct.unpack_from("<I", data, opt_offset + 28)
        (size_of_headers,) = struct.unpack_from("<I", data, opt_offset + 60)
        (subsystem_raw,) = struct.unpack_from("<H", data, opt_offset + 68)
        (num_rva_and_sizes,) = struct.unpack_from("<I", data, opt_offset + 92)
        dd_offset = opt_offset + 96
    elif opt_magic == 0x020B:
        pe_format = "PE32+"
        if opt_header_size < 112:
            raise ExeRepackageRefusal("EXE_INVALID_PE", "truncated PE32+ optional header")
        (entry_point_rva,) = struct.unpack_from("<I", data, opt_offset + 16)
        (image_base,) = struct.unpack_from("<Q", data, opt_offset + 24)
        (size_of_headers,) = struct.unpack_from("<I", data, opt_offset + 60)
        (subsystem_raw,) = struct.unpack_from("<H", data, opt_offset + 68)
        (num_rva_and_sizes,) = struct.unpack_from("<I", data, opt_offset + 108)
        dd_offset = opt_offset + 112
    else:
        raise ExeRepackageRefusal(
            "EXE_INVALID_PE", f"unsupported Optional Header magic 0x{opt_magic:04x}"
        )

    dd_count = min(16, num_rva_and_sizes, max(0, (opt_offset + opt_header_size - dd_offset) // 8))
    data_dirs_list: list[DataDirectoryEntry] = []
    for idx in range(dd_count):
        rva, sz = struct.unpack_from("<II", data, dd_offset + idx * 8)
        data_dirs_list.append(
            DataDirectoryEntry(index=idx, name=DATA_DIRECTORY_NAMES[idx], rva=rva, size=sz)
        )
    data_dirs = tuple(data_dirs_list)

    # 4) Section Table
    sec_table_offset = opt_offset + opt_header_size
    if sec_table_offset + num_sections * 40 > file_size:
        raise ExeRepackageRefusal(
            "EXE_INVALID_PE",
            f"section table truncated (sections={num_sections}, offset=0x{sec_table_offset:x})",
        )
    sections_list: list[SectionInfo] = []
    pe_image_end = sec_table_offset + num_sections * 40
    for idx in range(num_sections):
        off = sec_table_offset + idx * 40
        raw_name = data[off : off + 8]
        name = raw_name.split(b"\x00", 1)[0].decode("ascii", errors="replace")
        vsize, vaddr, raw_size, raw_ptr, _rel, _ln, _nr, _nl, sec_chars = struct.unpack_from(
            "<IIIIIIHHI", data, off + 8
        )
        sections_list.append(
            SectionInfo(
                name=name,
                virtual_size=vsize,
                virtual_address=vaddr,
                size_of_raw_data=raw_size,
                pointer_to_raw_data=raw_ptr,
                characteristics=sec_chars,
            )
        )
        if raw_size > 0:
            pe_image_end = max(pe_image_end, raw_ptr + raw_size)
    sections = tuple(sections_list)
    pe_image_end = min(pe_image_end, file_size)

    # 5) Import Directory Table & CLR Header
    imported_dlls, imported_symbols = _parse_imports(
        data, pe_format, sections, data_dirs, size_of_headers
    )
    is_dotnet_cil, clr_version, clr_flags, clr_meta_valid = _parse_clr_header(
        data, sections, data_dirs, size_of_headers, imported_dlls
    )

    # 6) Overlay & Embedded Payload Scanning
    overlay_offset = pe_image_end
    overlay_size = max(0, file_size - overlay_offset)

    installer_sigs_found: list[str] = []
    for sig_bytes, sig_name in INSTALLER_SIGNATURES:
        if sig_bytes in data:
            if sig_name not in installer_sigs_found:
                installer_sigs_found.append(sig_name)

    has_zip_overlay, zip_overlay_offset, jar_anatomy, zip_asar = _scan_zip_overlay(
        data, overlay_offset, limits=limits
    )
    direct_asar = None
    if zip_asar is None and overlay_size >= 16:
        direct_asar = _find_asar_in_bytes(data, overlay_offset, limits=limits)
    asar_anatomy = zip_asar or direct_asar

    # 7) Korean hints & Kernel driver / anti-tamper detection
    korean_hints = _detect_korean_hints(data, sections, imported_dlls)

    kernel_drivers_found: list[str] = []
    for dll in imported_dlls:
        if dll in KERNEL_DRIVER_IMPORTS or dll.endswith(".sys"):
            kernel_drivers_found.append(dll)

    kernel_antitamper_found: list[str] = []
    for sig_bytes, tag in KERNEL_ANTITAMPER_SIGNATURES:
        if sig_bytes in data and tag not in kernel_antitamper_found:
            kernel_antitamper_found.append(tag)

    machine = PE_MACHINE_MAP.get(machine_raw, f"0x{machine_raw:04x}")
    subsystem = PE_SUBSYSTEM_MAP.get(subsystem_raw, f"0x{subsystem_raw:04x}")
    is_dll = bool(characteristics & 0x2000)

    strategy, sub_strategy, deps, reasons = _recommend_strategy(
        pe_format=pe_format,
        subsystem=subsystem,
        imported_dlls=imported_dlls,
        is_dotnet_cil=is_dotnet_cil,
        asar=asar_anatomy,
        jar=jar_anatomy,
        korean_hints=korean_hints,
        kernel_drivers=tuple(kernel_drivers_found),
        kernel_antitamper=tuple(kernel_antitamper_found),
        installer_signatures=tuple(installer_sigs_found),
    )

    return ExeAnatomy(
        path=str(path.resolve()),
        file_name=path.name,
        file_size=file_size,
        sha256=hashlib.sha256(data).hexdigest(),
        pe_format=pe_format,
        machine=machine,
        machine_raw=machine_raw,
        subsystem=subsystem,
        subsystem_raw=subsystem_raw,
        is_dll=is_dll,
        e_lfanew=e_lfanew,
        entry_point_rva=entry_point_rva,
        image_base=image_base,
        size_of_headers=size_of_headers,
        sections=sections,
        data_directories=data_dirs,
        imported_dlls=imported_dlls,
        imported_symbols=imported_symbols,
        is_dotnet_cil=is_dotnet_cil,
        clr_runtime_version=clr_version,
        clr_flags=clr_flags,
        clr_metadata_valid=clr_meta_valid,
        pe_image_end=pe_image_end,
        overlay_offset=overlay_offset,
        overlay_size=overlay_size,
        installer_signatures=tuple(installer_sigs_found),
        has_zip_overlay=has_zip_overlay,
        zip_overlay_offset=zip_overlay_offset,
        asar=asar_anatomy,
        jar=jar_anatomy,
        korean_hints=korean_hints,
        kernel_drivers=tuple(kernel_drivers_found),
        kernel_antitamper=tuple(kernel_antitamper_found),
        recommended_strategy=strategy,
        recommended_sub_strategy=sub_strategy,
        recommended_dependencies=deps,
        strategy_reasons=reasons,
    )


# ---------------------------------------------------------------------------
# 3. R3 도장 결재 장부 + 독립 증인 SQLite CAS (sallim_os/witness.py 동일 규약)
# ---------------------------------------------------------------------------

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

INSTALL_LEDGER_SCHEMA = """
PRAGMA journal_mode = WAL;
PRAGMA synchronous = FULL;
PRAGMA foreign_keys = ON;

CREATE TABLE IF NOT EXISTS install_effect (
    effect_id TEXT PRIMARY KEY,
    verb TEXT NOT NULL,
    cls TEXT NOT NULL CHECK (cls = 'R3'),
    matter_id TEXT NOT NULL,
    app_id TEXT NOT NULL,
    slot_key TEXT NOT NULL,
    digest TEXT NOT NULL,
    face TEXT NOT NULL,
    payload_json TEXT NOT NULL,
    state TEXT NOT NULL CHECK (state IN ('draft', 'sealed', 'executed', 'failed', 'invalidated')),
    voice TEXT NOT NULL DEFAULT '',
    seal_nonce TEXT NOT NULL DEFAULT '',
    seal_proof_hash TEXT NOT NULL DEFAULT '',
    sealed_at INTEGER NOT NULL DEFAULT 0,
    expires_at INTEGER NOT NULL DEFAULT 0,
    used INTEGER NOT NULL DEFAULT 0 CHECK (used IN (0, 1)),
    invalidated INTEGER NOT NULL DEFAULT 0 CHECK (invalidated IN (0, 1)),
    created_at INTEGER NOT NULL,
    updated_at INTEGER NOT NULL
) STRICT;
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


class IndependentInstallWitness:
    """메인 장부와 물리적으로 분리된 설치 전용 독립 증인 CAS 저장소."""

    def __init__(self, path: str | Path) -> None:
        self.path = Path(path)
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

    def reserve_before_install(
        self, slot_key: str, effect_id: str, digest: str
    ) -> WitnessClaimResult:
        """설치 실행 직전 CAS로 슬롯을 원자 선점한다."""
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
                    reason=(
                        f"slot_already_claimed_by_witness(state={existing['state']}, "
                        f"effect={existing['effect_id']})"
                    ),
                )

            last = conn.execute(
                "SELECT curr_hash FROM witness_claim ORDER BY seq DESC LIMIT 1"
            ).fetchone()
            prev_hash = last["curr_hash"] if last else "0" * 64
            payload = f"{prev_hash}|{slot_key}|{effect_id}|{digest}|{now}".encode("utf-8")
            curr_hash = hashlib.sha256(payload).hexdigest()

            cur = conn.execute(
                """
                INSERT INTO witness_claim(
                    slot_key, effect_id, digest, state, prev_hash, curr_hash, claimed_at, updated_at
                )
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

    def verify_chain(self) -> bool:
        """증인 해시 체인 무결성 확인."""
        conn = self._connect()
        try:
            rows = conn.execute(
                "SELECT seq, slot_key, effect_id, digest, prev_hash, curr_hash, claimed_at "
                "FROM witness_claim ORDER BY seq ASC"
            ).fetchall()
            expected_prev = "0" * 64
            for row in rows:
                if row["prev_hash"] != expected_prev:
                    return False
                payload = (
                    f"{row['prev_hash']}|{row['slot_key']}|{row['effect_id']}|"
                    f"{row['digest']}|{row['claimed_at']}"
                ).encode("utf-8")
                if hashlib.sha256(payload).hexdigest() != row["curr_hash"]:
                    return False
                expected_prev = row["curr_hash"]
            return True
        finally:
            conn.close()


@dataclass(frozen=True)
class InstallProposal:
    effect_id: str
    verb: str
    cls: str
    matter_id: str
    app_id: str
    display_name: str
    slot_key: str
    digest: str
    face: str
    exe_path: str
    exe_sha256: str
    strategy: str
    sub_strategy: str
    dependencies: tuple[str, ...]
    sandbox_home: str
    desktop_entry_path: str
    anatomy: ExeAnatomy


@dataclass(frozen=True)
class SealToken:
    effect_id: str
    digest: str
    seal_proof: str
    sealed_at: int
    expires_at: int


class InstallSealLedger:
    """R3 앱 설치 결재 카드 및 1회성 HMAC 도장(Seal) 검증 저장소."""

    def __init__(self, db_path: str | Path, *, seal_secret: Optional[bytes] = None) -> None:
        self.db_path = Path(db_path)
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
            conn.executescript(INSTALL_LEDGER_SCHEMA)
        finally:
            conn.close()

    def _compute_seal_proof(
        self, effect_id: str, digest: str, nonce: str, sealed_at: int
    ) -> str:
        msg = f"kordel-r3-seal|{effect_id}|{digest}|{nonce}|{sealed_at}".encode("utf-8")
        return hmac.new(self._seal_secret, msg, hashlib.sha256).hexdigest()

    def create_draft(
        self,
        *,
        effect_id: str,
        verb: str,
        matter_id: str,
        app_id: str,
        slot_key: str,
        digest: str,
        face: str,
        payload: dict[str, Any],
        now: Optional[int] = None,
    ) -> None:
        ts = int(time.time() if now is None else now)
        conn = self._connect()
        try:
            conn.execute("BEGIN IMMEDIATE")
            conn.execute(
                """
                INSERT INTO install_effect(
                    effect_id, verb, cls, matter_id, app_id, slot_key, digest, face,
                    payload_json, state, created_at, updated_at
                )
                VALUES (?, ?, 'R3', ?, ?, ?, ?, ?, ?, 'draft', ?, ?)
                """,
                (
                    effect_id,
                    verb,
                    matter_id,
                    app_id,
                    slot_key,
                    digest,
                    face,
                    json.dumps(payload, ensure_ascii=False, sort_keys=True),
                    ts,
                    ts,
                ),
            )
            conn.execute("COMMIT")
        finally:
            conn.close()

    def approve_with_seal(
        self,
        effect_id: str,
        *,
        seen_face: str,
        voice: str = "seal",
        now: Optional[int] = None,
    ) -> SealToken:
        """주인의 R3 도장(Seal) 결재를 기록하고 1회성 HMAC seal_proof를 발급한다."""
        if voice != "seal":
            raise ExeRepackageRefusal(
                "EXE_SEAL_REQUIRED",
                f"voice={voice!r} is not accepted for R3 install; native 'seal' required",
            )
        ts = int(time.time() if now is None else now)
        conn = self._connect()
        try:
            conn.execute("BEGIN IMMEDIATE")
            row = conn.execute(
                "SELECT * FROM install_effect WHERE effect_id = ?", (effect_id,)
            ).fetchone()
            if row is None:
                conn.execute("ROLLBACK")
                raise ExeRepackageRefusal("EXE_SEAL_INVALID", f"unknown effect_id={effect_id}")
            if row["state"] != "draft" or row["invalidated"]:
                conn.execute("ROLLBACK")
                raise ExeRepackageRefusal(
                    "EXE_SEAL_INVALID", f"effect {effect_id} cannot be sealed from state={row['state']}"
                )
            if row["face"] != seen_face:
                conn.execute("ROLLBACK")
                raise ExeRepackageRefusal(
                    "EXE_SEAL_INVALID", "card face mismatch between proposal and owner view"
                )

            nonce = secrets.token_hex(16)
            proof = self._compute_seal_proof(effect_id, row["digest"], nonce, ts)
            proof_hash = hashlib.sha256(proof.encode("utf-8")).hexdigest()
            expires_at = ts + SEAL_TTL_SECONDS

            conn.execute(
                """
                UPDATE install_effect
                SET state = 'sealed', voice = 'seal', seal_nonce = ?, seal_proof_hash = ?,
                    sealed_at = ?, expires_at = ?, used = 0, updated_at = ?
                WHERE effect_id = ?
                """,
                (nonce, proof_hash, ts, expires_at, ts, effect_id),
            )
            conn.execute("COMMIT")
            return SealToken(
                effect_id=effect_id,
                digest=row["digest"],
                seal_proof=proof,
                sealed_at=ts,
                expires_at=expires_at,
            )
        except Exception:
            try:
                conn.execute("ROLLBACK")
            except sqlite3.Error:
                pass
            raise
        finally:
            conn.close()

    def authorize_and_consume(
        self,
        effect_id: str,
        seal_proof: str,
        *,
        expected_verb: str = DEFAULT_INSTALL_VERB,
        now: Optional[int] = None,
    ) -> dict[str, Any]:
        """설치 직전 R3 도장 3중 결속·만료(10분)·1회성 소비를 원자적으로 검증한다."""
        if not seal_proof or not isinstance(seal_proof, str):
            raise ExeRepackageRefusal("EXE_SEAL_REQUIRED", "missing seal_proof")
        ts = int(time.time() if now is None else now)
        conn = self._connect()
        try:
            conn.execute("BEGIN IMMEDIATE")
            row = conn.execute(
                "SELECT * FROM install_effect WHERE effect_id = ?", (effect_id,)
            ).fetchone()
            if row is None:
                conn.execute("ROLLBACK")
                raise ExeRepackageRefusal("EXE_SEAL_INVALID", f"unknown effect_id={effect_id}")
            if row["verb"] != expected_verb:
                conn.execute("ROLLBACK")
                raise ExeRepackageRefusal(
                    "EXE_SEAL_INVALID",
                    f"verb mismatch: expected {expected_verb}, got {row['verb']}",
                )
            if row["state"] == "draft" or row["voice"] != "seal":
                conn.execute("ROLLBACK")
                raise ExeRepackageRefusal("EXE_SEAL_REQUIRED", "effect has not been sealed")
            if row["invalidated"] or row["used"] or row["state"] != "sealed":
                conn.execute("ROLLBACK")
                raise ExeRepackageRefusal(
                    "EXE_SEAL_INVALID",
                    f"seal already consumed or invalidated (state={row['state']}, used={row['used']})",
                )
            if ts > int(row["expires_at"]):
                conn.execute("ROLLBACK")
                raise ExeRepackageRefusal(
                    "EXE_SEAL_EXPIRED",
                    f"seal expired at {row['expires_at']} (now={ts}, ttl={SEAL_TTL_SECONDS}s)",
                )
            expected_proof = self._compute_seal_proof(
                effect_id, row["digest"], row["seal_nonce"], int(row["sealed_at"])
            )
            if not hmac.compare_digest(expected_proof, seal_proof):
                conn.execute("ROLLBACK")
                raise ExeRepackageRefusal("EXE_SEAL_INVALID", "forged or mismatched HMAC seal_proof")
            expected_hash = hashlib.sha256(seal_proof.encode("utf-8")).hexdigest()
            if not hmac.compare_digest(expected_hash, row["seal_proof_hash"]):
                conn.execute("ROLLBACK")
                raise ExeRepackageRefusal("EXE_SEAL_INVALID", "seal_proof digest mismatch")

            # 즉시 1회성 소비
            conn.execute(
                "UPDATE install_effect SET used = 1, updated_at = ? WHERE effect_id = ?",
                (ts, effect_id),
            )
            conn.execute("COMMIT")
            return {
                "effect_id": row["effect_id"],
                "verb": row["verb"],
                "matter_id": row["matter_id"],
                "app_id": row["app_id"],
                "slot_key": row["slot_key"],
                "digest": row["digest"],
                "face": row["face"],
                "payload": json.loads(row["payload_json"]),
            }
        except Exception:
            try:
                conn.execute("ROLLBACK")
            except sqlite3.Error:
                pass
            raise
        finally:
            conn.close()

    def mark_state(self, effect_id: str, state: str) -> None:
        if state not in ("executed", "failed", "invalidated"):
            raise ValueError(f"invalid state: {state}")
        ts = int(time.time())
        conn = self._connect()
        try:
            conn.execute("BEGIN IMMEDIATE")
            conn.execute(
                "UPDATE install_effect SET state = ?, updated_at = ? WHERE effect_id = ?",
                (state, ts, effect_id),
            )
            conn.execute("COMMIT")
        finally:
            conn.close()


# ---------------------------------------------------------------------------
# 4. 3단 자동 리패키징 & 격리 설치 / 제거 엔진 (`KordelExeRepackager`)
# ---------------------------------------------------------------------------

@dataclass(frozen=True)
class InstalledAppRecord:
    app_id: str
    display_name: str
    strategy: str
    sub_strategy: str
    dependencies: tuple[str, ...]
    source_exe_name: str
    source_exe_sha256: str
    launcher_path: str
    app_dir: str
    sandbox_home: str
    desktop_entry_path: str
    manifest_path: str
    installed_at: int
    effect_id: str
    slot_key: str
    extra: dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass(frozen=True)
class UninstallResult:
    ok: bool
    app_id: str
    removed_paths: tuple[str, ...]
    residual_bytes: int


def _build_korean_fonts_reg() -> str:
    """Wine 환경에서 한글 네모 깨짐을 원천 방지하는 Windows .reg 파일 생성."""
    lines = [
        "Windows Registry Editor Version 5.00",
        "",
        "; Kordel Phase 3E — Auto-generated CJK Korean Font Substitutes",
        "; Prevents Korean tofu/box rendering in isolated Wine/Proton Bottles.",
        "",
        "[HKEY_LOCAL_MACHINE\\Software\\Microsoft\\Windows NT\\CurrentVersion\\FontSubstitutes]",
    ]
    for win_font, linux_font in KOREAN_FONT_SUBSTITUTES:
        lines.append(f'"{win_font}"="{linux_font}"')
    lines.extend(
        [
            "",
            "[HKEY_CURRENT_USER\\Software\\Wine\\Fonts\\Replacements]",
        ]
    )
    for win_font, linux_font in KOREAN_FONT_SUBSTITUTES:
        lines.append(f'"{win_font}"="{linux_font}"')
    lines.extend(
        [
            "",
            "[HKEY_CURRENT_USER\\Software\\Wine\\X11 Driver]",
            '"InputStyle"="root"',
            "",
        ]
    )
    return "\n".join(lines)


def _build_desktop_entry(
    *,
    app_id: str,
    display_name: str,
    launcher_path: Path,
    sandbox_home: Path,
    strategy: str,
    sub_strategy: str,
    source_sha256: str,
    terminal: bool = False,
) -> str:
    safe_name = sanitize_desktop_value(display_name)
    safe_comment = sanitize_desktop_value(
        f"Kordel repackaged Windows app ({strategy}/{sub_strategy}, sandboxed)"
    )
    exec_line = f'"{launcher_path}" %U'
    return "\n".join(
        [
            "[Desktop Entry]",
            "Version=1.5",
            "Type=Application",
            f"Name={safe_name}",
            f"Comment={safe_comment}",
            f"Exec={exec_line}",
            f"Terminal={'true' if terminal else 'false'}",
            "Categories=Utility;X-Kordel-Repackaged;",
            f"X-Kordel-App-Id={app_id}",
            f"X-Kordel-Strategy={strategy}",
            f"X-Kordel-Sub-Strategy={sub_strategy}",
            f"X-Kordel-Sandbox-Home={sandbox_home}",
            f"X-Kordel-Source-SHA256={source_sha256}",
            "",
        ]
    )


def _build_sandbox_prelude(
    *,
    app_id: str,
    sandbox_home: Path,
    sandbox_tmp: Path,
    blocked_ledger_dir: Path,
    blocked_keychain_dir: Path,
) -> str:
    unset_line = " ".join(SENSITIVE_UNSET_VARS)
    return "\n".join(
        [
            "#!/usr/bin/env bash",
            "set -euo pipefail",
            f"# Kordel Isolated App Launcher — app_id={app_id}",
            f"unset {unset_line}",
            f"export KORDEL_APP_ID={shlex.quote(app_id)}",
            "export KORDEL_SANDBOX_ENFORCED=1",
            f"export SANDBOX_HOME={shlex.quote(str(sandbox_home))}",
            f"export SANDBOX_TMP={shlex.quote(str(sandbox_tmp))}",
            f"export KORDEL_BLOCKED_LEDGER_DIR={shlex.quote(str(blocked_ledger_dir))}",
            f"export KORDEL_BLOCKED_KEYCHAIN_DIR={shlex.quote(str(blocked_keychain_dir))}",
            'mkdir -p "$SANDBOX_HOME/.config" "$SANDBOX_HOME/.local/share" "$SANDBOX_HOME/.cache" "$SANDBOX_TMP"',
            'export HOME="$SANDBOX_HOME"',
            'export XDG_CONFIG_HOME="$SANDBOX_HOME/.config"',
            'export XDG_DATA_HOME="$SANDBOX_HOME/.local/share"',
            'export XDG_CACHE_HOME="$SANDBOX_HOME/.cache"',
            'export TMPDIR="$SANDBOX_TMP"',
            'export KORDEL_BLOCKED_PATHS="$KORDEL_BLOCKED_LEDGER_DIR:$KORDEL_BLOCKED_KEYCHAIN_DIR"',
            "",
        ]
    )


class KordelExeRepackager:
    """Windows .exe 정적 해부 · 3단 자동 리패키징 · R3 도장 검역 설치/제거 엔진."""

    def __init__(
        self,
        install_root: str | Path,
        *,
        ledger_db_path: Optional[str | Path] = None,
        witness_db_path: Optional[str | Path] = None,
        blocked_ledger_dir: Optional[str | Path] = None,
        blocked_keychain_dir: Optional[str | Path] = None,
        seal_secret: Optional[bytes] = None,
        limits: SafetyLimits = SafetyLimits(),
    ) -> None:
        self.install_root = Path(install_root).resolve()
        self.bin_dir = self.install_root / "bin"
        self.share_dir = self.install_root / "share"
        self.sandboxes_dir = self.install_root / "sandboxes"
        self.applications_dir = self.install_root / "applications"
        self.registry_dir = self.install_root / "registry"
        self.registry_path = self.registry_dir / "installed_apps.json"
        self.limits = limits

        state_root = self.install_root / "_kordel_state"
        self.ledger = InstallSealLedger(
            ledger_db_path or (state_root / "install_ledger.sqlite3"),
            seal_secret=seal_secret,
        )
        self.witness = IndependentInstallWitness(
            witness_db_path or (state_root / "install_witness.sqlite3")
        )
        self.blocked_ledger_dir = Path(
            blocked_ledger_dir or self.ledger.db_path.parent
        ).resolve()
        self.blocked_keychain_dir = Path(
            blocked_keychain_dir or (Path.home() / "Library" / "Keychains")
        ).resolve()

        # 방어: 설치 루트가 장부/키체인 자체와 겹치지 않도록 확인
        if self.install_root == self.blocked_keychain_dir:
            raise ExeRepackageRefusal(
                "EXE_SANDBOX_VIOLATION", "install_root cannot equal keychain directory"
            )

    def _ensure_dirs(self) -> None:
        for d in (
            self.bin_dir,
            self.share_dir,
            self.sandboxes_dir,
            self.applications_dir,
            self.registry_dir,
        ):
            d.mkdir(parents=True, exist_ok=True)

    # ------------------------------------------------------------------
    # Registry Helpers
    # ------------------------------------------------------------------
    def _load_registry(self) -> dict[str, dict[str, Any]]:
        if not self.registry_path.is_file():
            return {}
        try:
            raw = json.loads(self.registry_path.read_text(encoding="utf-8"))
            return raw if isinstance(raw, dict) else {}
        except (OSError, json.JSONDecodeError):
            return {}

    def _save_registry(self, data: dict[str, dict[str, Any]]) -> None:
        self.registry_dir.mkdir(parents=True, exist_ok=True)
        tmp = self.registry_path.with_suffix(".json.tmp")
        tmp.write_text(json.dumps(data, ensure_ascii=False, indent=2, sort_keys=True), encoding="utf-8")
        os.replace(tmp, self.registry_path)

    def list_installed_apps(self) -> list[InstalledAppRecord]:
        reg = self._load_registry()
        records: list[InstalledAppRecord] = []
        for app_id in sorted(reg.keys()):
            entry = reg[app_id]
            records.append(
                InstalledAppRecord(
                    app_id=entry["app_id"],
                    display_name=entry["display_name"],
                    strategy=entry["strategy"],
                    sub_strategy=entry["sub_strategy"],
                    dependencies=tuple(entry.get("dependencies", ())),
                    source_exe_name=entry["source_exe_name"],
                    source_exe_sha256=entry["source_exe_sha256"],
                    launcher_path=entry["launcher_path"],
                    app_dir=entry["app_dir"],
                    sandbox_home=entry["sandbox_home"],
                    desktop_entry_path=entry["desktop_entry_path"],
                    manifest_path=entry["manifest_path"],
                    installed_at=int(entry["installed_at"]),
                    effect_id=entry["effect_id"],
                    slot_key=entry["slot_key"],
                    extra=dict(entry.get("extra", {})),
                )
            )
        return records

    # ------------------------------------------------------------------
    # Step 1: Static Inspection (Zero Execution)
    # ------------------------------------------------------------------
    def inspect_exe(self, exe_path: str | Path) -> ExeAnatomy:
        return inspect_exe(exe_path, limits=self.limits)

    # ------------------------------------------------------------------
    # Step 2: R3 Proposal & Approval
    # ------------------------------------------------------------------
    def _build_job_digest(
        self,
        *,
        effect_id: str,
        verb: str,
        matter_id: str,
        app_id: str,
        display_name: str,
        slot_key: str,
        exe_sha256: str,
        strategy: str,
        sub_strategy: str,
        dependencies: tuple[str, ...],
        sandbox_home: str,
        desktop_entry_path: str,
        face: str,
        occurrence: str,
    ) -> str:
        # 17-field Kordel JOB canonical digest
        job = {
            "id": effect_id,
            "verb": verb,
            "cls": "R3",
            "matter": matter_id,
            "to": [app_id],
            "via": f"{strategy}:{sub_strategy}",
            "occ": occurrence,
            "purpose": f"install_windows_exe:{display_name}",
            "carried": list(dependencies),
            "text": {"form": "r3_install_card", "body": face},
            "files": [exe_sha256],
            "at": sandbox_home,
            "until": desktop_entry_path,
            "amount": 0,
            "again": slot_key,
            "epoch": 1,
            "salt": "kordel-p3e-exe-repackager",
        }
        return hashlib.sha256(_canonical_json_bytes(job)).hexdigest()

    def propose_install(
        self,
        exe_path: str | Path,
        *,
        app_id: Optional[str] = None,
        display_name: Optional[str] = None,
        matter_id: str = "system-apps",
        occurrence: str = "v1",
        now: Optional[int] = None,
    ) -> InstallProposal:
        """비실행 정적 해부 후 R3 도장 결재 초안을 생성한다."""
        anatomy = self.inspect_exe(exe_path)

        # 정적 해부 시 이미 ASAR 경로 탈출/크기 초과가 발견된 악성 바이너리는 결재 카드조차 띄우지 않고 즉시 거절
        if anatomy.asar is not None and anatomy.asar.has_traversal_risk:
            raise ExeRepackageRefusal(
                "EXE_ARCHIVE_TRAVERSAL_BLOCKED",
                anatomy.asar.traversal_detail or "path traversal detected in ASAR",
            )
        if anatomy.asar is not None and anatomy.asar.has_limit_risk:
            raise ExeRepackageRefusal(
                "EXE_PAYLOAD_LIMIT_EXCEEDED",
                anatomy.asar.limit_detail or "payload size limit exceeded in ASAR",
            )
        # ZIP 오버레이도 사전 경로/폭탄 검증 (악성 아카이브 조기 차단)
        if anatomy.has_zip_overlay and anatomy.zip_overlay_offset is not None:
            raw_zip = Path(anatomy.path).read_bytes()[anatomy.zip_overlay_offset :]
            validate_zip_bytes_safely(raw_zip, Path("/__kordel_zip_check__"), limits=self.limits)

        inferred_name = (
            display_name
            or (anatomy.asar.package_name if anatomy.asar and anatomy.asar.package_name else "")
            or Path(anatomy.file_name).stem
        )
        resolved_app_id = sanitize_app_id(app_id) if app_id else derive_app_id(inferred_name)
        safe_display = sanitize_desktop_value(inferred_name)

        sandbox_home = self.sandboxes_dir / resolved_app_id / "home"
        desktop_path = self.applications_dir / f"kordel-{resolved_app_id}.desktop"
        effect_id = f"eff_inst_{secrets.token_hex(8)}"
        slot_key = f"{matter_id}|{resolved_app_id}|{DEFAULT_INSTALL_VERB}|{occurrence}"

        face = "\n".join(
            [
                f"[R3 앱 설치 결재] {safe_display} ({resolved_app_id})",
                f"- 원본 파일: {anatomy.file_name} (SHA-256: {anatomy.sha256[:16]}...)",
                f"- 아키텍처: {anatomy.pe_format} / {anatomy.machine} / {anatomy.subsystem}",
                f"- 자동 선택 전략: {anatomy.recommended_strategy} ({anatomy.recommended_sub_strategy})",
                f"- 자동 의존성: {', '.join(anatomy.recommended_dependencies) or '없음'}",
                f"- 격리 홈: {sandbox_home} (코델 장부·키체인 접근 차단)",
                f"- 데스크톱 런처: {desktop_path.name}",
                f"- 슬롯 키: {slot_key}",
            ]
        )

        digest = self._build_job_digest(
            effect_id=effect_id,
            verb=DEFAULT_INSTALL_VERB,
            matter_id=matter_id,
            app_id=resolved_app_id,
            display_name=safe_display,
            slot_key=slot_key,
            exe_sha256=anatomy.sha256,
            strategy=anatomy.recommended_strategy,
            sub_strategy=anatomy.recommended_sub_strategy,
            dependencies=anatomy.recommended_dependencies,
            sandbox_home=str(sandbox_home),
            desktop_entry_path=str(desktop_path),
            face=face,
            occurrence=occurrence,
        )

        payload = {
            "exe_path": anatomy.path,
            "exe_sha256": anatomy.sha256,
            "exe_file_name": anatomy.file_name,
            "app_id": resolved_app_id,
            "display_name": safe_display,
            "strategy": anatomy.recommended_strategy,
            "sub_strategy": anatomy.recommended_sub_strategy,
            "dependencies": list(anatomy.recommended_dependencies),
            "sandbox_home": str(sandbox_home),
            "desktop_entry_path": str(desktop_path),
            "occurrence": occurrence,
        }

        self.ledger.create_draft(
            effect_id=effect_id,
            verb=DEFAULT_INSTALL_VERB,
            matter_id=matter_id,
            app_id=resolved_app_id,
            slot_key=slot_key,
            digest=digest,
            face=face,
            payload=payload,
            now=now,
        )

        return InstallProposal(
            effect_id=effect_id,
            verb=DEFAULT_INSTALL_VERB,
            cls="R3",
            matter_id=matter_id,
            app_id=resolved_app_id,
            display_name=safe_display,
            slot_key=slot_key,
            digest=digest,
            face=face,
            exe_path=anatomy.path,
            exe_sha256=anatomy.sha256,
            strategy=anatomy.recommended_strategy,
            sub_strategy=anatomy.recommended_sub_strategy,
            dependencies=anatomy.recommended_dependencies,
            sandbox_home=str(sandbox_home),
            desktop_entry_path=str(desktop_path),
            anatomy=anatomy,
        )

    def approve_proposal(
        self,
        proposal: InstallProposal,
        *,
        seen_face: Optional[str] = None,
        voice: str = "seal",
        now: Optional[int] = None,
    ) -> SealToken:
        return self.ledger.approve_with_seal(
            proposal.effect_id,
            seen_face=proposal.face if seen_face is None else seen_face,
            voice=voice,
            now=now,
        )

    # ------------------------------------------------------------------
    # Step 3: Authenticated Repackage & Install (3 Tiers)
    # ------------------------------------------------------------------
    def install_repackaged_app(
        self,
        effect_id: str,
        seal_proof: str,
        *,
        now: Optional[int] = None,
    ) -> InstalledAppRecord:
        """R3 도장 + 독립 증인 CAS 통과 후 3단 자동 리패키징 설치를 수행한다."""
        auth = self.ledger.authorize_and_consume(
            effect_id,
            seal_proof,
            expected_verb=DEFAULT_INSTALL_VERB,
            now=now,
        )
        slot_key = auth["slot_key"]
        digest = auth["digest"]
        payload = auth["payload"]
        app_id = sanitize_app_id(payload["app_id"])

        # 독립 증인 CAS 선점 (중복 설치 · DB 되감기 원천 차단)
        claim = self.witness.reserve_before_install(slot_key, effect_id, digest)
        if not claim.granted:
            self.ledger.mark_state(effect_id, "failed")
            raise ExeRepackageRefusal("EXE_WITNESS_DUPLICATE_BLOCKED", claim.reason)

        try:
            reg = self._load_registry()
            if app_id in reg:
                raise ExeRepackageRefusal(
                    "EXE_APP_ALREADY_INSTALLED", f"app_id={app_id} is already installed"
                )

            exe_path = Path(payload["exe_path"])
            if not exe_path.is_file():
                raise ExeRepackageRefusal("EXE_INVALID_PE", f"source exe disappeared: {exe_path}")
            current_sha = _sha256_file(exe_path)
            if current_sha != payload["exe_sha256"]:
                raise ExeRepackageRefusal(
                    "EXE_SEAL_INVALID",
                    "source .exe SHA-256 changed after R3 seal approval (TOCTOU blocked)",
                )

            anatomy = self.inspect_exe(exe_path)
            record = self._execute_repackage(
                anatomy=anatomy,
                app_id=app_id,
                display_name=payload["display_name"],
                effect_id=effect_id,
                slot_key=slot_key,
            )
            reg[app_id] = record.to_dict()
            self._save_registry(reg)
            self.witness.mark_outcome(slot_key, effect_id, "confirmed")
            self.ledger.mark_state(effect_id, "executed")
            return record
        except Exception:
            self.witness.mark_outcome(slot_key, effect_id, "failed")
            self.ledger.mark_state(effect_id, "failed")
            # 실패 시 부분 설치 잔여물 즉시 롤백
            self._purge_app_paths(app_id)
            raise

    def repackage_and_install(
        self,
        exe_path: str | Path,
        *,
        seal_approver: Callable[[InstallProposal], SealToken],
        app_id: Optional[str] = None,
        display_name: Optional[str] = None,
        matter_id: str = "system-apps",
        occurrence: str = "v1",
        now: Optional[int] = None,
    ) -> InstalledAppRecord:
        """단일 진입점: 정적 해부 → R3 결재 제안 → 외부 도장 승인 콜백 → 리패키징 설치."""
        proposal = self.propose_install(
            exe_path,
            app_id=app_id,
            display_name=display_name,
            matter_id=matter_id,
            occurrence=occurrence,
            now=now,
        )
        token = seal_approver(proposal)
        if not isinstance(token, SealToken):
            raise ExeRepackageRefusal("EXE_SEAL_REQUIRED", "seal_approver did not return SealToken")
        return self.install_repackaged_app(token.effect_id, token.seal_proof, now=now)

    def _execute_repackage(
        self,
        *,
        anatomy: ExeAnatomy,
        app_id: str,
        display_name: str,
        effect_id: str,
        slot_key: str,
    ) -> InstalledAppRecord:
        self._ensure_dirs()
        app_dir = self.share_dir / app_id
        sandbox_root = self.sandboxes_dir / app_id
        sandbox_home = sandbox_root / "home"
        sandbox_tmp = sandbox_root / "tmp"
        launcher_path = self.bin_dir / app_id
        desktop_path = self.applications_dir / f"kordel-{app_id}.desktop"
        manifest_path = app_dir / "manifest.json"

        app_dir.mkdir(parents=True, exist_ok=True)
        sandbox_home.mkdir(parents=True, exist_ok=True)
        sandbox_tmp.mkdir(parents=True, exist_ok=True)

        strategy = anatomy.recommended_strategy
        sub_strategy = anatomy.recommended_sub_strategy
        extra: dict[str, Any] = {}

        if strategy == "native_repackage":
            if sub_strategy == "electron_asar":
                extra = self._repackage_electron_asar(
                    anatomy, app_id, app_dir, sandbox_home, sandbox_tmp, launcher_path
                )
            elif sub_strategy == "jvm_jar":
                extra = self._repackage_jvm_jar(
                    anatomy, app_id, app_dir, sandbox_home, sandbox_tmp, launcher_path
                )
            elif sub_strategy == "dotnet_cil":
                extra = self._repackage_dotnet_cil(
                    anatomy, app_id, app_dir, sandbox_home, sandbox_tmp, launcher_path
                )
            else:
                raise ExeRepackageRefusal("EXE_REPACKAGE_FAILED", f"unknown native sub_strategy={sub_strategy}")
        elif strategy == "wine_bottle":
            extra = self._repackage_wine_bottle(
                anatomy, app_id, app_dir, sandbox_home, sandbox_tmp, launcher_path
            )
        elif strategy == "kvm_winapps_seamless":
            extra = self._repackage_kvm_winapps(
                anatomy, app_id, display_name, app_dir, sandbox_home, sandbox_tmp, launcher_path
            )
        else:
            raise ExeRepackageRefusal("EXE_REPACKAGE_FAILED", f"unknown strategy={strategy}")

        # 실행 권한 부여
        launcher_path.chmod(0o755)

        # Freedesktop .desktop 생성
        desktop_content = _build_desktop_entry(
            app_id=app_id,
            display_name=display_name,
            launcher_path=launcher_path,
            sandbox_home=sandbox_home,
            strategy=strategy,
            sub_strategy=sub_strategy,
            source_sha256=anatomy.sha256,
            terminal=(anatomy.subsystem == "WINDOWS_CUI"),
        )
        desktop_path.write_text(desktop_content, encoding="utf-8")

        installed_at = int(time.time())
        record = InstalledAppRecord(
            app_id=app_id,
            display_name=display_name,
            strategy=strategy,
            sub_strategy=sub_strategy,
            dependencies=anatomy.recommended_dependencies,
            source_exe_name=anatomy.file_name,
            source_exe_sha256=anatomy.sha256,
            launcher_path=str(launcher_path),
            app_dir=str(app_dir),
            sandbox_home=str(sandbox_home),
            desktop_entry_path=str(desktop_path),
            manifest_path=str(manifest_path),
            installed_at=installed_at,
            effect_id=effect_id,
            slot_key=slot_key,
            extra=extra,
        )
        manifest_payload = {
            "record": record.to_dict(),
            "anatomy_summary": {
                "pe_format": anatomy.pe_format,
                "machine": anatomy.machine,
                "subsystem": anatomy.subsystem,
                "imported_dlls": list(anatomy.imported_dlls),
                "is_dotnet_cil": anatomy.is_dotnet_cil,
                "clr_runtime_version": anatomy.clr_runtime_version,
                "installer_signatures": list(anatomy.installer_signatures),
                "kernel_drivers": list(anatomy.kernel_drivers),
                "kernel_antitamper": list(anatomy.kernel_antitamper),
                "strategy_reasons": list(anatomy.strategy_reasons),
            },
            "sandbox_policy": {
                "sandbox_home": str(sandbox_home),
                "blocked_ledger_dir": str(self.blocked_ledger_dir),
                "blocked_keychain_dir": str(self.blocked_keychain_dir),
            },
        }
        manifest_path.write_text(
            json.dumps(manifest_payload, ensure_ascii=False, indent=2, sort_keys=True),
            encoding="utf-8",
        )
        return record

    # ------------------------------------------------------------------
    # Tier 1-A: Electron ASAR -> Native Bundle
    # ------------------------------------------------------------------
    def _repackage_electron_asar(
        self,
        anatomy: ExeAnatomy,
        app_id: str,
        app_dir: Path,
        sandbox_home: Path,
        sandbox_tmp: Path,
        launcher_path: Path,
    ) -> dict[str, Any]:
        if anatomy.asar is None:
            raise ExeRepackageRefusal("EXE_REPACKAGE_FAILED", "missing ASAR metadata")
        exe_bytes = Path(anatomy.path).read_bytes()
        unpacked_dir = app_dir / "app"

        if anatomy.asar.source == "overlay":
            extracted = extract_asar_bytes_safely(
                exe_bytes, unpacked_dir, offset=anatomy.asar.offset, limits=self.limits
            )
        elif anatomy.asar.source == "zip_member":
            if anatomy.zip_overlay_offset is None:
                raise ExeRepackageRefusal("EXE_REPACKAGE_FAILED", "missing ZIP overlay offset")
            zip_bytes = exe_bytes[anatomy.zip_overlay_offset :]
            validate_zip_bytes_safely(zip_bytes, app_dir / "_zip_check", limits=self.limits)
            with zipfile.ZipFile(io.BytesIO(zip_bytes), "r") as zf:
                info = zf.getinfo(anatomy.asar.zip_member_name)
                asar_raw = _read_zip_member_bounded(zf, info, self.limits)
            extracted = extract_asar_bytes_safely(
                asar_raw, unpacked_dir, offset=0, limits=self.limits
            )
        else:
            raise ExeRepackageRefusal("EXE_REPACKAGE_FAILED", f"unsupported ASAR source={anatomy.asar.source}")

        pkg_path = unpacked_dir / "package.json"
        if not pkg_path.is_file():
            raise ExeRepackageRefusal("EXE_REPACKAGE_FAILED", "extracted ASAR lacks package.json")
        pkg = json.loads(pkg_path.read_text(encoding="utf-8"))
        main_rel = str(pkg.get("main") or "index.js")
        # 엔트리포인트 경로 역시 탈출 검증
        entry_path = validate_archive_member_path(
            main_rel, unpacked_dir, is_symlink=False, max_depth=self.limits.max_directory_depth
        )
        if not entry_path.is_file():
            raise ExeRepackageRefusal(
                "EXE_REPACKAGE_FAILED", f"package.json main entry not found: {main_rel}"
            )

        prelude = _build_sandbox_prelude(
            app_id=app_id,
            sandbox_home=sandbox_home,
            sandbox_tmp=sandbox_tmp,
            blocked_ledger_dir=self.blocked_ledger_dir,
            blocked_keychain_dir=self.blocked_keychain_dir,
        )
        script = (
            prelude
            + "\n".join(
                [
                    f"APP_DIR={shlex.quote(str(unpacked_dir))}",
                    f"ENTRY_JS={shlex.quote(str(entry_path))}",
                    'export PATH="$PATH:/usr/local/bin:/opt/homebrew/bin:$HOME/.local/bin:'
                    + shlex.quote(str(Path.home() / ".local" / "bin"))
                    + '"',
                    'NODE_BIN="$(command -v node || true)"',
                    'ELECTRON_BIN="$(command -v electron || true)"',
                    'if [[ "${KORDEL_FORCE_NODE:-0}" != "1" && -n "$ELECTRON_BIN" && -n "${DISPLAY:-${WAYLAND_DISPLAY:-}}" ]]; then',
                    '  if command -v bwrap >/dev/null 2>&1; then',
                    '    exec bwrap --unshare-pid --die-with-parent --ro-bind / / \\',
                    '      --bind "$SANDBOX_HOME" "$SANDBOX_HOME" \\',
                    '      --tmpfs "$KORDEL_BLOCKED_LEDGER_DIR" \\',
                    '      --tmpfs "$KORDEL_BLOCKED_KEYCHAIN_DIR" \\',
                    '      --setenv HOME "$SANDBOX_HOME" \\',
                    '      "$ELECTRON_BIN" "$APP_DIR" "$@"',
                    "  else",
                    '    exec "$ELECTRON_BIN" "$APP_DIR" "$@"',
                    "  fi",
                    'elif [[ -n "$NODE_BIN" ]]; then',
                    '  exec "$NODE_BIN" "$ENTRY_JS" "$@"',
                    "else",
                    '  echo "ERROR: neither electron nor node runtime found" >&2',
                    "  exit 127",
                    "fi",
                    "",
                ]
            )
        )
        launcher_path.write_text(script, encoding="utf-8")
        return {
            "package_name": str(pkg.get("name") or ""),
            "package_version": str(pkg.get("version") or ""),
            "package_main": main_rel,
            "entry_script": str(entry_path),
            "extracted_file_count": len(extracted),
        }

    # ------------------------------------------------------------------
    # Tier 1-B: Launch4j / Java JAR-in-EXE -> Native JVM Bundle
    # ------------------------------------------------------------------
    def _repackage_jvm_jar(
        self,
        anatomy: ExeAnatomy,
        app_id: str,
        app_dir: Path,
        sandbox_home: Path,
        sandbox_tmp: Path,
        launcher_path: Path,
    ) -> dict[str, Any]:
        if anatomy.jar is None:
            raise ExeRepackageRefusal("EXE_REPACKAGE_FAILED", "missing JAR overlay metadata")
        exe_bytes = Path(anatomy.path).read_bytes()
        jar_bytes = exe_bytes[anatomy.jar.overlay_offset :]

        # PE 껍데기 제거 검증: 반드시 PK\x03\x04로 시작 + ZipSlip/폭탄 전수 검증
        if not jar_bytes.startswith(b"PK\x03\x04"):
            raise ExeRepackageRefusal("EXE_REPACKAGE_FAILED", "extracted JAR does not start with PK\\x03\\x04")
        validate_zip_bytes_safely(jar_bytes, app_dir / "_jar_check", limits=self.limits)

        unpacked_dir = app_dir / "app"
        unpacked_dir.mkdir(parents=True, exist_ok=True)
        jar_path = unpacked_dir / f"{app_id}.jar"
        jar_path.write_bytes(jar_bytes)
        jar_sha256 = hashlib.sha256(jar_bytes).hexdigest()

        prelude = _build_sandbox_prelude(
            app_id=app_id,
            sandbox_home=sandbox_home,
            sandbox_tmp=sandbox_tmp,
            blocked_ledger_dir=self.blocked_ledger_dir,
            blocked_keychain_dir=self.blocked_keychain_dir,
        )
        script = (
            prelude
            + "\n".join(
                [
                    f"JAR_PATH={shlex.quote(str(jar_path))}",
                    'JAVA_BIN="$(command -v java || true)"',
                    'if [[ -z "$JAVA_BIN" ]]; then',
                    '  echo "ERROR: java runtime not found" >&2',
                    "  exit 127",
                    "fi",
                    'if command -v bwrap >/dev/null 2>&1; then',
                    '  exec bwrap --unshare-pid --die-with-parent --ro-bind / / \\',
                    '    --bind "$SANDBOX_HOME" "$SANDBOX_HOME" \\',
                    '    --tmpfs "$KORDEL_BLOCKED_LEDGER_DIR" \\',
                    '    --tmpfs "$KORDEL_BLOCKED_KEYCHAIN_DIR" \\',
                    '    --setenv HOME "$SANDBOX_HOME" \\',
                    '    "$JAVA_BIN" "-Duser.home=$SANDBOX_HOME" "-Djava.io.tmpdir=$SANDBOX_TMP" -jar "$JAR_PATH" "$@"',
                    "else",
                    '  exec "$JAVA_BIN" "-Duser.home=$SANDBOX_HOME" "-Djava.io.tmpdir=$SANDBOX_TMP" -jar "$JAR_PATH" "$@"',
                    "fi",
                    "",
                ]
            )
        )
        launcher_path.write_text(script, encoding="utf-8")
        return {
            "jar_path": str(jar_path),
            "jar_sha256": jar_sha256,
            "jar_size": len(jar_bytes),
            "main_class": anatomy.jar.main_class,
            "class_file_count": anatomy.jar.class_file_count,
            "pe_stub_stripped_bytes": anatomy.jar.overlay_offset,
        }

    # ------------------------------------------------------------------
    # Tier 1-C: .NET CIL Managed Assembly -> Native dotnet/mono Bundle
    # ------------------------------------------------------------------
    def _repackage_dotnet_cil(
        self,
        anatomy: ExeAnatomy,
        app_id: str,
        app_dir: Path,
        sandbox_home: Path,
        sandbox_tmp: Path,
        launcher_path: Path,
    ) -> dict[str, Any]:
        unpacked_dir = app_dir / "app"
        unpacked_dir.mkdir(parents=True, exist_ok=True)
        assembly_path = unpacked_dir / f"{app_id}.exe"
        shutil.copy2(anatomy.path, assembly_path)

        prelude = _build_sandbox_prelude(
            app_id=app_id,
            sandbox_home=sandbox_home,
            sandbox_tmp=sandbox_tmp,
            blocked_ledger_dir=self.blocked_ledger_dir,
            blocked_keychain_dir=self.blocked_keychain_dir,
        )
        script = (
            prelude
            + "\n".join(
                [
                    f"ASSEMBLY_PATH={shlex.quote(str(assembly_path))}",
                    'export DOTNET_CLI_HOME="$SANDBOX_HOME"',
                    'export DOTNET_CLI_TELEMETRY_OPTOUT=1',
                    'DOTNET_BIN="$(command -v dotnet || true)"',
                    'MONO_BIN="$(command -v mono || true)"',
                    'if [[ -n "$DOTNET_BIN" ]]; then',
                    '  exec "$DOTNET_BIN" "$ASSEMBLY_PATH" "$@"',
                    'elif [[ -n "$MONO_BIN" ]]; then',
                    '  exec "$MONO_BIN" "$ASSEMBLY_PATH" "$@"',
                    "else",
                    '  echo "ERROR: neither dotnet nor mono runtime found for CIL assembly" >&2',
                    "  exit 127",
                    "fi",
                    "",
                ]
            )
        )
        launcher_path.write_text(script, encoding="utf-8")
        return {
            "assembly_path": str(assembly_path),
            "clr_runtime_version": anatomy.clr_runtime_version,
            "clr_flags": anatomy.clr_flags,
            "clr_metadata_valid": anatomy.clr_metadata_valid,
            "supported_runtimes": ["dotnet", "mono"],
        }

    # ------------------------------------------------------------------
    # Tier 2: Auto-Tuned Isolated Wine/Proton Bottle
    # ------------------------------------------------------------------
    def _repackage_wine_bottle(
        self,
        anatomy: ExeAnatomy,
        app_id: str,
        app_dir: Path,
        sandbox_home: Path,
        sandbox_tmp: Path,
        launcher_path: Path,
    ) -> dict[str, Any]:
        bottle_dir = app_dir / "bottle"
        wine_prefix = bottle_dir / "prefix"
        drive_c_app = wine_prefix / "drive_c" / "Program Files" / app_id
        drive_c_app.mkdir(parents=True, exist_ok=True)

        payload_exe = drive_c_app / anatomy.file_name
        shutil.copy2(anatomy.path, payload_exe)

        wine_arch = "win64" if anatomy.pe_format == "PE32+" else "win32"
        deps = list(anatomy.recommended_dependencies)

        reg_path: Optional[Path] = None
        if "cjk_korean_fonts" in deps:
            reg_path = bottle_dir / "kordel_korean_fonts.reg"
            reg_path.write_text(_build_korean_fonts_reg(), encoding="utf-8")

        winetricks_verbs = [d for d in deps if d in ("vcrun2022", "dxvk", "vkd3d_proton", "gdiplus")]
        wine_profile = {
            "app_id": app_id,
            "wine_arch": wine_arch,
            "wine_prefix": str(wine_prefix),
            "payload_exe": str(payload_exe),
            "dependencies": deps,
            "winetricks_verbs": winetricks_verbs,
            "korean_font_reg": str(reg_path) if reg_path else None,
            "sandbox_isolation": {
                "bwrap_enabled_on_linux": True,
                "exclude_host_documents": True,
                "exclude_kordel_ledger": str(self.blocked_ledger_dir),
                "exclude_keychain": str(self.blocked_keychain_dir),
                "disable_winemenubuilder": True,
            },
            "imported_dlls": list(anatomy.imported_dlls),
            "korean_hints": list(anatomy.korean_hints),
        }
        profile_path = bottle_dir / "wine_profile.json"
        profile_path.write_text(
            json.dumps(wine_profile, ensure_ascii=False, indent=2, sort_keys=True),
            encoding="utf-8",
        )

        prelude = _build_sandbox_prelude(
            app_id=app_id,
            sandbox_home=sandbox_home,
            sandbox_tmp=sandbox_tmp,
            blocked_ledger_dir=self.blocked_ledger_dir,
            blocked_keychain_dir=self.blocked_keychain_dir,
        )
        reg_apply_lines = []
        if reg_path is not None:
            reg_apply_lines = [
                f"KOREAN_FONT_REG={shlex.quote(str(reg_path))}",
                'if [[ ! -f "$WINEPREFIX/.kordel_fonts_applied" ]]; then',
                '  "$WINE_BIN" regedit /S "$KOREAN_FONT_REG" || true',
                '  touch "$WINEPREFIX/.kordel_fonts_applied"',
                "fi",
            ]
        winetricks_lines = []
        if winetricks_verbs:
            verbs_str = " ".join(shlex.quote(v) for v in winetricks_verbs)
            winetricks_lines = [
                'if command -v winetricks >/dev/null 2>&1 && [[ ! -f "$WINEPREFIX/.kordel_verbs_applied" ]]; then',
                f"  winetricks -q {verbs_str} || true",
                '  touch "$WINEPREFIX/.kordel_verbs_applied"',
                "fi",
            ]

        script = (
            prelude
            + "\n".join(
                [
                    f"export WINEPREFIX={shlex.quote(str(wine_prefix))}",
                    f"export WINEARCH={shlex.quote(wine_arch)}",
                    'export WINEDLLOVERRIDES="winemenubuilder.exe=d"',
                    'export LANG="ko_KR.UTF-8"',
                    'export LC_ALL="ko_KR.UTF-8"',
                    f"PAYLOAD_EXE={shlex.quote(str(payload_exe))}",
                    'WINE_BIN="$(command -v proton || command -v wine64 || command -v wine || true)"',
                    'if [[ -z "$WINE_BIN" ]]; then',
                    '  echo "ERROR: wine/proton runtime not found" >&2',
                    "  exit 127",
                    "fi",
                    *reg_apply_lines,
                    *winetricks_lines,
                    f"export KORDEL_BLOCKED_DOCUMENTS_DIR={shlex.quote(str((Path.home() / 'Documents').resolve()))}",
                    'if command -v bwrap >/dev/null 2>&1; then',
                    '  exec bwrap \\',
                    "    --unshare-pid --die-with-parent \\",
                    "    --ro-bind / / \\",
                    '    --dev /dev --proc /proc \\',
                    '    --bind "$WINEPREFIX" "$WINEPREFIX" \\',
                    '    --bind "$SANDBOX_HOME" "$SANDBOX_HOME" \\',
                    '    --tmpfs "$KORDEL_BLOCKED_LEDGER_DIR" \\',
                    '    --tmpfs "$KORDEL_BLOCKED_KEYCHAIN_DIR" \\',
                    '    --tmpfs "$KORDEL_BLOCKED_DOCUMENTS_DIR" \\',
                    '    --setenv HOME "$SANDBOX_HOME" \\',
                    '    --setenv WINEPREFIX "$WINEPREFIX" \\',
                    '    "$WINE_BIN" "$PAYLOAD_EXE" "$@"',
                    "else",
                    '  exec "$WINE_BIN" "$PAYLOAD_EXE" "$@"',
                    "fi",
                    "",
                ]
            )
        )
        launcher_path.write_text(script, encoding="utf-8")
        return {
            "wine_arch": wine_arch,
            "wine_prefix": str(wine_prefix),
            "payload_exe": str(payload_exe),
            "wine_profile_path": str(profile_path),
            "korean_font_reg_path": str(reg_path) if reg_path else None,
            "winetricks_verbs": winetricks_verbs,
        }

    # ------------------------------------------------------------------
    # Tier 3: Kernel Driver / Anti-Tamper -> KVM / WinApps Seamless RDP
    # ------------------------------------------------------------------
    def _repackage_kvm_winapps(
        self,
        anatomy: ExeAnatomy,
        app_id: str,
        display_name: str,
        app_dir: Path,
        sandbox_home: Path,
        sandbox_tmp: Path,
        launcher_path: Path,
    ) -> dict[str, Any]:
        vm_dir = app_dir / "vm"
        vm_dir.mkdir(parents=True, exist_ok=True)
        quarantined_exe = vm_dir / anatomy.file_name
        shutil.copy2(anatomy.path, quarantined_exe)

        rdp_path = vm_dir / f"{app_id}.rdp"
        rdp_content = "\n".join(
            [
                "full address:s:127.0.0.1:3389",
                "remoteapplicationmode:i:1",
                f"remoteapplicationname:s:{sanitize_desktop_value(display_name)}",
                f"remoteapplicationprogram:s:C:\\KordelDrop\\{app_id}\\{anatomy.file_name}",
                "redirectclipboard:i:1",
                "redirectprinters:i:0",
                "drivestoredirect:s:",
                "",
            ]
        )
        rdp_path.write_text(rdp_content, encoding="utf-8")

        vm_manifest = {
            "app_id": app_id,
            "display_name": display_name,
            "delegation_mode": "kvm_winapps_seamless",
            "reason": list(anatomy.strategy_reasons),
            "detected_kernel_drivers": list(anatomy.kernel_drivers),
            "detected_kernel_antitamper": list(anatomy.kernel_antitamper),
            "subsystem": anatomy.subsystem,
            "quarantined_installer": str(quarantined_exe),
            "rdp_profile": str(rdp_path),
            "vm_isolation": {
                "hypervisor": "kvm_qemu",
                "seamless_protocol": "winapps_freerdp_remoteapp",
                "shared_folder": str(sandbox_home / "dropbox"),
                "host_ledger_mounted": False,
                "host_keychain_mounted": False,
                "wine_bypassed": True,
            },
        }
        vm_manifest_path = vm_dir / "winapps_seamless.json"
        vm_manifest_path.write_text(
            json.dumps(vm_manifest, ensure_ascii=False, indent=2, sort_keys=True),
            encoding="utf-8",
        )

        prelude = _build_sandbox_prelude(
            app_id=app_id,
            sandbox_home=sandbox_home,
            sandbox_tmp=sandbox_tmp,
            blocked_ledger_dir=self.blocked_ledger_dir,
            blocked_keychain_dir=self.blocked_keychain_dir,
        )
        script = (
            prelude
            + "\n".join(
                [
                    f"VM_MANIFEST={shlex.quote(str(vm_manifest_path))}",
                    f"RDP_PROFILE={shlex.quote(str(rdp_path))}",
                    'mkdir -p "$SANDBOX_HOME/dropbox"',
                    'if command -v winapps >/dev/null 2>&1; then',
                    f'  exec winapps {shlex.quote(app_id)} "$@"',
                    'elif command -v xfreerdp >/dev/null 2>&1; then',
                    '  exec xfreerdp "$RDP_PROFILE" /dynamic-resolution +clipboard "$@"',
                    "else",
                    '  echo "Kordel Tier 3 KVM/WinApps Seamless Delegation Ready: $VM_MANIFEST"',
                    "  exit 0",
                    "fi",
                    "",
                ]
            )
        )
        launcher_path.write_text(script, encoding="utf-8")
        return {
            "vm_manifest_path": str(vm_manifest_path),
            "rdp_profile_path": str(rdp_path),
            "quarantined_exe": str(quarantined_exe),
            "detected_kernel_drivers": list(anatomy.kernel_drivers),
            "detected_kernel_antitamper": list(anatomy.kernel_antitamper),
        }

    # ------------------------------------------------------------------
    # Step 4: Clean Uninstall (0-Byte Residual Verification)
    # ------------------------------------------------------------------
    def _app_paths(self, app_id: str) -> tuple[Path, Path, Path, Path]:
        return (
            self.bin_dir / app_id,
            self.share_dir / app_id,
            self.sandboxes_dir / app_id,
            self.applications_dir / f"kordel-{app_id}.desktop",
        )

    def _measure_path_bytes(self, p: Path) -> int:
        if not p.exists() and not p.is_symlink():
            return 0
        if p.is_symlink() or p.is_file():
            try:
                return p.lstat().st_size
            except OSError:
                return 0
        total = 0
        for root, _dirs, files in os.walk(p):
            for fname in files:
                fp = Path(root) / fname
                try:
                    total += fp.lstat().st_size
                except OSError:
                    pass
        return total

    def _purge_app_paths(self, app_id: str) -> list[str]:
        removed: list[str] = []
        for p in self._app_paths(app_id):
            if p.is_symlink() or p.is_file():
                p.unlink()
                removed.append(str(p))
            elif p.is_dir():
                shutil.rmtree(p)
                removed.append(str(p))
        return removed

    def propose_uninstall(
        self,
        app_id: str,
        *,
        matter_id: str = "system-apps",
        occurrence: str = "uninstall-v1",
        now: Optional[int] = None,
    ) -> dict[str, Any]:
        safe_id = sanitize_app_id(app_id)
        reg = self._load_registry()
        if safe_id not in reg:
            raise ExeRepackageRefusal("EXE_APP_NOT_FOUND", f"app_id={safe_id} not installed")
        entry = reg[safe_id]
        effect_id = f"eff_uninst_{secrets.token_hex(8)}"
        slot_key = f"{matter_id}|{safe_id}|{DEFAULT_UNINSTALL_VERB}|{occurrence}"
        face = (
            f"[R3 앱 완전 제거 결재] {entry['display_name']} ({safe_id})\n"
            f"- 제거 대상: 번들({entry['app_dir']}), 격리 홈({entry['sandbox_home']}), "
            f"런처({entry['launcher_path']}), 데스크톱 엔트리({entry['desktop_entry_path']})"
        )
        digest = hashlib.sha256(
            _canonical_json_bytes({"effect_id": effect_id, "app_id": safe_id, "slot_key": slot_key, "face": face})
        ).hexdigest()
        self.ledger.create_draft(
            effect_id=effect_id,
            verb=DEFAULT_UNINSTALL_VERB,
            matter_id=matter_id,
            app_id=safe_id,
            slot_key=slot_key,
            digest=digest,
            face=face,
            payload={"app_id": safe_id},
            now=now,
        )
        return {
            "effect_id": effect_id,
            "verb": DEFAULT_UNINSTALL_VERB,
            "cls": "R3",
            "app_id": safe_id,
            "slot_key": slot_key,
            "digest": digest,
            "face": face,
        }

    def uninstall_app(
        self,
        app_id: str,
        *,
        effect_id: Optional[str] = None,
        seal_proof: Optional[str] = None,
        now: Optional[int] = None,
    ) -> UninstallResult:
        """설치된 앱 번들, 격리 홈, 실행 래퍼, .desktop을 잔여 0바이트로 완전 제거한다."""
        safe_id = sanitize_app_id(app_id)
        if effect_id is not None or seal_proof is not None:
            if not effect_id or not seal_proof:
                raise ExeRepackageRefusal("EXE_SEAL_REQUIRED", "both effect_id and seal_proof required")
            self.ledger.authorize_and_consume(
                effect_id, seal_proof, expected_verb=DEFAULT_UNINSTALL_VERB, now=now
            )

        reg = self._load_registry()
        if safe_id not in reg:
            raise ExeRepackageRefusal("EXE_APP_NOT_FOUND", f"app_id={safe_id} not installed")

        removed = self._purge_app_paths(safe_id)
        del reg[safe_id]
        self._save_registry(reg)

        residual = sum(self._measure_path_bytes(p) for p in self._app_paths(safe_id))
        if effect_id is not None:
            self.ledger.mark_state(effect_id, "executed")

        return UninstallResult(
            ok=(residual == 0),
            app_id=safe_id,
            removed_paths=tuple(removed),
            residual_bytes=residual,
        )

    # ------------------------------------------------------------------
    # MCP Tool Dispatch Handler
    # ------------------------------------------------------------------
    def handle_mcp_call(self, arguments: dict[str, Any]) -> dict[str, Any]:
        """KORDEL_INSTALL_APP_TOOL_DEFINITION 규격에 따른 MCP 디스패처."""
        if not isinstance(arguments, dict):
            raise ExeRepackageRefusal("EXE_REPACKAGE_FAILED", "arguments must be an object")
        allowed_keys = set(KORDEL_INSTALL_APP_TOOL_DEFINITION["inputSchema"]["properties"].keys())
        extra_keys = set(arguments.keys()) - allowed_keys
        if extra_keys:
            raise ExeRepackageRefusal(
                "EXE_REPACKAGE_FAILED", f"unexpected MCP parameters: {sorted(extra_keys)}"
            )
        action = arguments.get("action")
        if action == "inspect":
            exe_path = arguments.get("exe_path")
            if not exe_path:
                raise ExeRepackageRefusal("EXE_INVALID_PE", "exe_path is required for inspect")
            anatomy = self.inspect_exe(exe_path)
            return {"ok": True, "action": "inspect", "anatomy": anatomy.to_dict()}

        if action == "propose_install":
            exe_path = arguments.get("exe_path")
            if not exe_path:
                raise ExeRepackageRefusal("EXE_INVALID_PE", "exe_path is required for propose_install")
            proposal = self.propose_install(
                exe_path,
                app_id=arguments.get("app_id"),
                display_name=arguments.get("display_name"),
                matter_id=arguments.get("matter_id") or "system-apps",
                occurrence=arguments.get("occurrence") or "v1",
            )
            return {
                "ok": True,
                "action": "propose_install",
                "requires_owner_seal": True,
                "proposal": {
                    "effect_id": proposal.effect_id,
                    "verb": proposal.verb,
                    "cls": proposal.cls,
                    "app_id": proposal.app_id,
                    "display_name": proposal.display_name,
                    "slot_key": proposal.slot_key,
                    "digest": proposal.digest,
                    "face": proposal.face,
                    "strategy": proposal.strategy,
                    "sub_strategy": proposal.sub_strategy,
                    "dependencies": list(proposal.dependencies),
                },
            }

        if action == "list":
            apps = self.list_installed_apps()
            return {"ok": True, "action": "list", "apps": [a.to_dict() for a in apps]}

        if action == "propose_uninstall":
            app_id = arguments.get("app_id")
            if not app_id:
                raise ExeRepackageRefusal("EXE_UNSAFE_APP_ID", "app_id is required for propose_uninstall")
            draft = self.propose_uninstall(
                app_id,
                matter_id=arguments.get("matter_id") or "system-apps",
                occurrence=arguments.get("occurrence") or "uninstall-v1",
            )
            return {
                "ok": True,
                "action": "propose_uninstall",
                "requires_owner_seal": True,
                "proposal": draft,
            }

        raise ExeRepackageRefusal("EXE_REPACKAGE_FAILED", f"unknown action={action!r}")
