"""Kordel Phase 3G — WSM-Inspired Seamless Window Stream, Idle Auto-Pause & EULA-Safe BYO Guest Runtime Bridge.

표준 라이브러리 100% 기반의 코델(Kordel) 게스트 가상 런타임 브리지(`KordelGuestRuntimeBridge`):
  1. GuestRuntimeLifecycleController:
     - WSM(Windows Subsystem for macOS)에서 착안한 Idle Auto-Pause 상태 기계
       (`stopped` -> `running` <-> `paused` -> `stopped`).
     - 표준 라이브러리 `socket`으로 구현한 실제 QEMU QMP(JSON over Unix Domain Socket / TCP Loopback)
       클라이언트(`qmp_capabilities`, `query-status`, `stop`, `cont`, `system_powerdown`, `quit`)
       및 제어된 `SIGSTOP`/`SIGCONT` 폴백.
     - 열린 게스트 창이 0개가 된 뒤 `idle_pause_seconds`(기본 60초) 경과 시 자동 동면(`paused`),
       새 창 또는 AI 백그라운드 조작 요청 시 콜드 부팅 없이 QMP `cont`로 즉시 깨우기(`running`).
     - vGPU 가속 프로파일(`virtio_vulkan` / `metal_host`) 및 `proto_exe_installer` Tier 3
       매니페스트(`winapps_seamless.json`) 자동 파싱·격리 스테이징 연동.
  2. HeadlessWindowStreamController & NarrowChannelGate:
     - 전체 게스트 바탕화면을 노출하지 않고 개별 앱 창(`window_id`, `app_id`, `title`,
       `width`, `height`, `visible_on_host: bool`) 단위로 스트리밍·조작.
     - `visible_on_host=False` AI 헤드리스 백그라운드 모드: 사용자 모니터를 가리지 않고
       `capture_window_frame(window_id)`(PNG 시그니처·IHDR·CRC 검증 바이트 반환) 및
       `send_window_input(window_id, action, x, y, text, key)`(클릭·한글 텍스트·키 입력) 수행.
     - `NarrowChannelGate`: 호스트 전체 드라이브(`~`, `/`, `Documents`, 코델 장부 DB, 키체인)
       마운트 100% 차단(`VM_HOST_MOUNT_FORBIDDEN`) 및 `inbox/`·`outbox/` 단일 파일 사본 교환
       (경로 탈출·심볼릭 링크 차단).
  3. ExternalGuestRuntimeBridge & EulaComplianceFirewall:
     - 비(非)애플 호스트(`host_os != "darwin"`)에서 macOS 이미지 자동 다운로드·프로비저닝·번들 내장
       요청을 스키마·런타임 양쪽에서 100% 하드 블록(`VM_EULA_MACOS_PROVISION_FORBIDDEN`).
     - 공식 기본 슬롯(`windows_exe_microvm`: KVM/WinApps 호환)과 파워유저 BYO 외부 런타임 슬롯
       (WinApps/KVM/WSM/UTM 등) 분리.
     - BYO 외부 슬롯 등록 시 `R3 도장(Seal)` + 17필드 JOB SHA-256 `digest` + 1회성 HMAC
       `seal_proof` + 물리 분리 독립 증인 SQLite CAS(`verb='vm.register_external_runtime'`) 강제.
  4. MCP 도구 스키마(`KORDEL_VM_BRIDGE_TOOL_DEFINITION`) 및 통합 디스패처.
"""

from __future__ import annotations

import base64
import binascii
import hashlib
import hmac
import json
import os
import re
import secrets
import shutil
import signal
import socket
import sqlite3
import stat
import struct
import sys
import threading
import time
import urllib.parse
import zlib
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Callable, Dict, Iterable, List, Optional, Sequence, Tuple

# =============================================================================
# 1. 상수 · 17필드 JOB 규격 · 오류 카탈로그
# =============================================================================

DEFAULT_IDLE_PAUSE_SECONDS: float = 60.0
DEFAULT_SEAL_TTL_SECONDS: int = 600
DEFAULT_MAX_STAGE_FILE_BYTES: int = 32 * 1024 * 1024  # 32 MiB
DEFAULT_MAX_STAGE_FILES_PER_WINDOW: int = 128

OFFICIAL_DEFAULT_RUNTIME_ID = "windows_exe_microvm"
DEFAULT_REGISTER_VERB = "vm.register_external_runtime"

ALLOWED_RUNTIME_STATES = frozenset({"stopped", "running", "paused"})
ALLOWED_VGPU_BACKENDS = frozenset({"virtio_vulkan", "metal_host"})
ALLOWED_RUNTIME_FLAVORS = frozenset({"kvm_winapps", "wsm", "utm", "qemu_kvm", "custom_byo"})
ALLOWED_INPUT_ACTIONS = frozenset(
    {"click", "double_click", "right_click", "move", "type_text", "key_press", "scroll"}
)
ALLOWED_MCP_ACTIONS = frozenset(
    {
        "status",
        "open_window",
        "capture_window",
        "send_input",
        "close_window",
        "stage_file",
        "propose_register_runtime",
    }
)

# sallim_os/gate.py 17필드 JOB 표준
JOB_FIELDS: Tuple[str, ...] = (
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

VM_BRIDGE_ERROR_CATALOG: Dict[str, Dict[str, Any]] = {
    "VM_EULA_MACOS_PROVISION_FORBIDDEN": {
        "http_status": 403,
        "retryable": False,
        "summary": "비(非)애플 호스트에서는 Apple EULA 준수를 위해 macOS 이미지 자동 다운로드·프로비저닝·번들 내장이 원천 금지됩니다.",
    },
    "VM_HOST_MOUNT_FORBIDDEN": {
        "http_status": 403,
        "retryable": False,
        "summary": "호스트 드라이브·홈·Documents·코델 장부 DB·키체인 등 민감 경로의 게스트 마운트 또는 반출은 금지됩니다.",
    },
    "VM_PATH_TRAVERSAL_BLOCKED": {
        "http_status": 403,
        "retryable": False,
        "summary": "경로 탈출(..), 절대경로, 심볼릭 링크 또는 비정상 문자가 감지되어 차단되었습니다.",
    },
    "VM_FILE_LIMIT_EXCEEDED": {
        "http_status": 413,
        "retryable": False,
        "summary": "좁은 파일 통로(Narrow Channel)의 단일 파일 크기 또는 창별 파일 개수 상한을 초과했습니다.",
    },
    "VM_SEAL_REQUIRED": {
        "http_status": 403,
        "retryable": False,
        "summary": "BYO 외부 가상 런타임 등록에는 본체 네이티브 R3 도장(voice='seal') 결재가 필수입니다.",
    },
    "VM_SEAL_INVALID": {
        "http_status": 403,
        "retryable": False,
        "summary": "도장 서명(seal_proof)이 위조되었거나, 결재 카드와 불일치하거나, 이미 소비되었습니다.",
    },
    "VM_SEAL_EXPIRED": {
        "http_status": 409,
        "retryable": False,
        "summary": "R3 도장 유효시간(10분)이 만료되었습니다. 새 결재 카드를 발행해 주세요.",
    },
    "VM_FACE_MISMATCH": {
        "http_status": 409,
        "retryable": False,
        "summary": "주인이 확인한 결재 카드 문구(seen_face)가 실제 실행 명세(face)와 일치하지 않습니다.",
    },
    "VM_WITNESS_DUPLICATE": {
        "http_status": 409,
        "retryable": False,
        "summary": "독립 증인(Independent Witness) CAS가 동일 런타임 슬롯의 중복 등록을 차단했습니다.",
    },
    "VM_RUNTIME_NOT_FOUND": {
        "http_status": 404,
        "retryable": False,
        "summary": "지정된 게스트 가상 런타임 슬롯을 찾을 수 없습니다.",
    },
    "VM_RUNTIME_STATE_INVALID": {
        "http_status": 409,
        "retryable": False,
        "summary": "현재 런타임 상태에서는 요청한 생명주기 전이를 수행할 수 없습니다.",
    },
    "VM_QMP_PROTOCOL_ERROR": {
        "http_status": 502,
        "retryable": True,
        "summary": "로컬 QMP 제어 소켓 통신 또는 프로토콜 협상에 실패했습니다.",
    },
    "VM_WINDOW_NOT_FOUND": {
        "http_status": 404,
        "retryable": False,
        "summary": "지정된 게스트 창(window_id)을 찾을 수 없습니다.",
    },
    "VM_STREAM_PROTOCOL_ERROR": {
        "http_status": 502,
        "retryable": True,
        "summary": "게스트 창 스트림 게이트웨이 통신 또는 PNG 프레임 검증에 실패했습니다.",
    },
    "VM_MANIFEST_INVALID": {
        "http_status": 400,
        "retryable": False,
        "summary": "Tier 3 winapps_seamless.json 매니페스트 형식이 올바르지 않거나 안전 정책을 위반합니다.",
    },
    "VM_INVALID_REQUEST": {
        "http_status": 400,
        "retryable": False,
        "summary": "요청 인자 또는 엔드포인트 형식이 규격에 맞지 않습니다.",
    },
}


class VmBridgeRefusal(Exception):
    """코델 VM 브리지의 결정론적 정책 거부 예외."""

    def __init__(self, code: str, detail: str = "", *, extra: Optional[Dict[str, Any]] = None) -> None:
        meta = VM_BRIDGE_ERROR_CATALOG.get(
            code,
            {"http_status": 400, "retryable": False, "summary": code},
        )
        self.code = code
        self.detail = detail
        self.http_status = int(meta["http_status"])
        self.retryable = bool(meta["retryable"])
        self.summary = str(meta["summary"])
        self.extra = dict(extra or {})
        msg = f"{code}: {detail}" if detail else f"{code}: {self.summary}"
        super().__init__(msg)

    def to_dict(self) -> Dict[str, Any]:
        return {
            "ok": False,
            "error_code": self.code,
            "http_status": self.http_status,
            "retryable": self.retryable,
            "summary": self.summary,
            "detail": self.detail,
            "extra": self.extra,
        }


# =============================================================================
# 2. 공통 유틸리티 (호스트 OS 정규화, 로컬 엔드포인트 검증, PNG 인코딩·검증)
# =============================================================================


def normalize_host_os(host_os: Optional[str] = None) -> str:
    """호스트 OS 문자열을 'darwin' | 'linux' | 'windows' 등으로 정규화한다."""
    raw = (host_os if host_os is not None else sys.platform).strip().lower()
    if raw.startswith("darwin") or raw in ("macos", "osx"):
        return "darwin"
    if raw.startswith("linux"):
        return "linux"
    if raw.startswith("win") or raw in ("cygwin", "msys"):
        return "windows"
    return raw or "unknown"


def parse_local_endpoint(endpoint: str) -> Tuple[str, Any]:
    """로컬 전용 엔드포인트(Unix Domain Socket 또는 Loopback TCP)만 허용·파싱한다.

    외부 네트워크 접속을 원천 차단하기 위해 비(非)루프백 호스트는 무조건 거부한다.
    """
    if not isinstance(endpoint, str) or not endpoint.strip():
        raise VmBridgeRefusal("VM_INVALID_REQUEST", "endpoint must be a non-empty string")
    raw = endpoint.strip()
    if "\x00" in raw or "\n" in raw or "\r" in raw:
        raise VmBridgeRefusal("VM_INVALID_REQUEST", "endpoint contains forbidden control characters")

    if raw.startswith("unix://"):
        sock_path = raw[len("unix://") :]
        if not sock_path or ".." in Path(sock_path).parts:
            raise VmBridgeRefusal("VM_PATH_TRAVERSAL_BLOCKED", f"invalid unix socket path: {raw}")
        return ("unix", sock_path)

    if raw.startswith("tcp://"):
        parsed = urllib.parse.urlparse(raw)
        host = (parsed.hostname or "").lower()
        port = parsed.port
        if host not in ("127.0.0.1", "localhost", "::1"):
            raise VmBridgeRefusal(
                "VM_INVALID_REQUEST",
                f"external network endpoint forbidden (loopback only): {raw}",
            )
        if port is None or not (1 <= port <= 65535):
            raise VmBridgeRefusal("VM_INVALID_REQUEST", f"invalid loopback TCP port: {raw}")
        return ("tcp", (host, int(port)))

    # 스킴이 없는 절대 경로는 Unix Domain Socket으로 해석
    if raw.startswith("/"):
        if ".." in Path(raw).parts:
            raise VmBridgeRefusal("VM_PATH_TRAVERSAL_BLOCKED", f"invalid unix socket path: {raw}")
        return ("unix", raw)

    raise VmBridgeRefusal(
        "VM_INVALID_REQUEST",
        f"unsupported endpoint scheme (use unix:// or tcp://127.0.0.1:<port>): {raw}",
    )


def connect_local_endpoint(endpoint: str, *, timeout: float = 3.0) -> socket.socket:
    """검증된 로컬 전용 엔드포인트(UDS 또는 Loopback TCP)에 연결한다."""
    kind, target = parse_local_endpoint(endpoint)
    if kind == "unix":
        sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        sock.settimeout(timeout)
        sock.connect(str(target))
        return sock
    host, port = target
    family = socket.AF_INET6 if host == "::1" else socket.AF_INET
    sock = socket.socket(family, socket.SOCK_STREAM)
    sock.settimeout(timeout)
    try:
        sock.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
    except OSError:
        pass
    sock.connect((host, port))
    return sock


def _validate_identifier(value: str, label: str, *, max_len: int = 64) -> str:
    if not isinstance(value, str) or not value.strip():
        raise VmBridgeRefusal("VM_INVALID_REQUEST", f"{label} must be non-empty")
    cleaned = value.strip()
    if len(cleaned) > max_len or not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9._-]*", cleaned):
        raise VmBridgeRefusal(
            "VM_PATH_TRAVERSAL_BLOCKED",
            f"invalid {label}: {cleaned!r}",
        )
    if ".." in cleaned:
        raise VmBridgeRefusal("VM_PATH_TRAVERSAL_BLOCKED", f"traversal in {label}: {cleaned!r}")
    return cleaned


# --- Pure-Python PNG Encoder & Validator (stdlib struct + zlib) ---

PNG_SIGNATURE = b"\x89PNG\r\n\x1a\n"


def _png_chunk(chunk_type: bytes, data: bytes) -> bytes:
    assert len(chunk_type) == 4
    crc = binascii.crc32(chunk_type + data) & 0xFFFFFFFF
    return struct.pack(">I", len(data)) + chunk_type + data + struct.pack(">I", crc)


def encode_rgb_png(
    width: int,
    height: int,
    rgb_bytes: bytes,
    *,
    text_metadata: Optional[Dict[str, str]] = None,
) -> bytes:
    """표준 라이브러리만으로 규격 준수 24-bit RGB PNG 바이트를 생성한다."""
    if width <= 0 or height <= 0:
        raise ValueError("PNG width and height must be positive")
    expected_len = width * height * 3
    if len(rgb_bytes) != expected_len:
        raise ValueError(f"expected {expected_len} RGB bytes, got {len(rgb_bytes)}")

    stride = width * 3
    raw_rows = bytearray()
    for y in range(height):
        raw_rows.append(0)  # Filter type 0 (None)
        start = y * stride
        raw_rows.extend(rgb_bytes[start : start + stride])

    ihdr = struct.pack(">IIBBBBB", width, height, 8, 2, 0, 0, 0)
    chunks = [PNG_SIGNATURE, _png_chunk(b"IHDR", ihdr)]

    if text_metadata:
        for k, v in sorted(text_metadata.items()):
            key_bytes = str(k).encode("latin-1", errors="ignore")[:79]
            val_bytes = str(v).encode("utf-8")
            # iTXt: keyword\0 compression_flag(0) compression_method(0) lang\0 translated\0 utf8_text
            itxt_payload = key_bytes + b"\x00\x00\x00\x00\x00" + val_bytes
            chunks.append(_png_chunk(b"iTXt", itxt_payload))

    compressed = zlib.compress(bytes(raw_rows), level=6)
    chunks.append(_png_chunk(b"IDAT", compressed))
    chunks.append(_png_chunk(b"IEND", b""))
    return b"".join(chunks)


def validate_png_bytes(data: bytes) -> Dict[str, Any]:
    """PNG 시그니처, IHDR/IDAT/IEND 청크 및 CRC32, zlib 무결성을 정밀 검증한다."""
    if not isinstance(data, (bytes, bytearray)) or len(data) < 33:
        raise VmBridgeRefusal("VM_STREAM_PROTOCOL_ERROR", "PNG frame is empty or truncated")
    raw = bytes(data)
    if not raw.startswith(PNG_SIGNATURE):
        raise VmBridgeRefusal("VM_STREAM_PROTOCOL_ERROR", "invalid PNG signature header")

    pos = len(PNG_SIGNATURE)
    width = 0
    height = 0
    bit_depth = 0
    color_type = 0
    saw_ihdr = False
    saw_iend = False
    idat_parts: List[bytes] = []
    metadata: Dict[str, str] = {}

    while pos + 12 <= len(raw):
        length = struct.unpack(">I", raw[pos : pos + 4])[0]
        chunk_type = raw[pos + 4 : pos + 8]
        data_start = pos + 8
        data_end = data_start + length
        crc_end = data_end + 4
        if crc_end > len(raw):
            raise VmBridgeRefusal("VM_STREAM_PROTOCOL_ERROR", f"truncated PNG chunk: {chunk_type!r}")
        chunk_data = raw[data_start:data_end]
        expected_crc = struct.unpack(">I", raw[data_end:crc_end])[0]
        actual_crc = binascii.crc32(chunk_type + chunk_data) & 0xFFFFFFFF
        if actual_crc != expected_crc:
            raise VmBridgeRefusal("VM_STREAM_PROTOCOL_ERROR", f"PNG CRC mismatch in chunk {chunk_type!r}")

        if chunk_type == b"IHDR":
            if length != 13:
                raise VmBridgeRefusal("VM_STREAM_PROTOCOL_ERROR", "invalid IHDR length")
            width, height, bit_depth, color_type, _comp, _filt, _inter = struct.unpack(
                ">IIBBBBB", chunk_data
            )
            if width <= 0 or height <= 0:
                raise VmBridgeRefusal("VM_STREAM_PROTOCOL_ERROR", "invalid PNG dimensions")
            saw_ihdr = True
        elif chunk_type == b"IDAT":
            idat_parts.append(chunk_data)
        elif chunk_type == b"iTXt":
            parts = chunk_data.split(b"\x00", 5)
            if len(parts) >= 6:
                k = parts[0].decode("latin-1", errors="ignore")
                v = parts[5].decode("utf-8", errors="replace")
                metadata[k] = v
        elif chunk_type == b"tEXt":
            if b"\x00" in chunk_data:
                kb, vb = chunk_data.split(b"\x00", 1)
                metadata[kb.decode("latin-1", errors="ignore")] = vb.decode("latin-1", errors="replace")
        elif chunk_type == b"IEND":
            saw_iend = True
            pos = crc_end
            break

        pos = crc_end

    if not saw_ihdr or not idat_parts or not saw_iend:
        raise VmBridgeRefusal(
            "VM_STREAM_PROTOCOL_ERROR",
            f"incomplete PNG structure (IHDR={saw_ihdr}, IDAT={bool(idat_parts)}, IEND={saw_iend})",
        )
    try:
        zlib.decompress(b"".join(idat_parts))
    except zlib.error as exc:
        raise VmBridgeRefusal("VM_STREAM_PROTOCOL_ERROR", f"corrupted PNG IDAT stream: {exc}") from exc

    return {
        "valid_png": True,
        "width": width,
        "height": height,
        "bit_depth": bit_depth,
        "color_type": color_type,
        "byte_size": len(raw),
        "sha256": hashlib.sha256(raw).hexdigest(),
        "metadata": metadata,
    }


# =============================================================================
# 3. Apple EULA 법적 방화벽 (`EulaComplianceFirewall`)
# =============================================================================


class EulaComplianceFirewall:
    """비(非)애플 호스트에서 macOS 이미지 자동 다운로드·프로비저닝·번들 내장을
    스키마·런타임 양쪽에서 100% 하드 블록하는 법적 안전 방화벽.

    글로벌 상용 배포 시 Apple macOS SLA/EULA 및 DMCA 분쟁 위험을 코드 차원에서 제거한다.
    파워유저가 직접 설치한 외부 런타임(WinApps/KVM/WSM/UTM 등)은 자동 다운로드/이미지 번들링 없이
    로컬 엔드포인트 연결(BYO + R3 도장)만 허용한다.
    """

    MACOS_FAMILY_TOKENS = frozenset(
        {
            "macos",
            "mac_os",
            "osx",
            "os_x",
            "darwin",
            "mac",
            "hackintosh",
            "sonoma",
            "sequoia",
            "ventura",
            "monterey",
            "bigsur",
            "catalina",
        }
    )

    APPLE_RECOVERY_DOMAINS = (
        "swscan.apple.com",
        "swcdn.apple.com",
        "osrecovery.apple.com",
        "updates.cdn-apple.com",
        "mesu.apple.com",
        "apple.com",
        "cdn-apple.com",
    )

    MACOS_IMAGE_MARKERS = (
        ".ipsw",
        "basesystem.dmg",
        "recoveryimage.dmg",
        "installassistant.pkg",
        "sharedsupport.dmg",
        "installesd.dmg",
        "macos_installer",
        "gibmacos",
        "fetch-macos",
        "macrecovery",
        "apple_recovery",
    )

    MACOS_PROVISION_ACTIONS = frozenset(
        {
            "provision_macos",
            "download_macos",
            "bundle_macos",
            "fetch_macos_recovery",
            "install_macos_guest",
            "auto_provision_macos",
        }
    )

    def __init__(self, *, host_os: Optional[str] = None) -> None:
        self.host_os = normalize_host_os(host_os)

    def _is_macos_family(self, value: Optional[str]) -> bool:
        if not value:
            return False
        norm = re.sub(r"[^a-z0-9_]", "", str(value).strip().lower())
        return norm in self.MACOS_FAMILY_TOKENS or "macos" in norm or "hackintosh" in norm

    def _contains_macos_provision_artifact(self, text: Optional[str]) -> Optional[str]:
        if not text:
            return None
        low = str(text).strip().lower()
        for domain in self.APPLE_RECOVERY_DOMAINS:
            if domain in low:
                return f"apple_url:{domain}"
        for marker in self.MACOS_IMAGE_MARKERS:
            if marker in low:
                return f"macos_artifact:{marker}"
        return None

    def validate_schema_payload(
        self,
        payload: Dict[str, Any],
        *,
        host_os: Optional[str] = None,
    ) -> None:
        """스키마 입력 계층에서 비(非)애플 호스트 macOS 자동 다운로드·내장 요청을 사전 차단한다."""
        effective_host = normalize_host_os(host_os if host_os is not None else self.host_os)
        if effective_host == "darwin":
            return

        action = str(payload.get("action") or "").strip().lower()
        if action in self.MACOS_PROVISION_ACTIONS:
            raise VmBridgeRefusal(
                "VM_EULA_MACOS_PROVISION_FORBIDDEN",
                f"schema blocked forbidden action '{action}' on non-Apple host ({effective_host})",
                extra={"layer": "schema", "host_os": effective_host, "action": action},
            )

        self.enforce_runtime_policy(
            os_family=payload.get("os_family"),
            auto_download=bool(payload.get("auto_download", False)),
            bundled_image=bool(payload.get("bundled_image", False)),
            provision_os=bool(payload.get("provision_os", False)),
            image_url=payload.get("image_url") or payload.get("auto_download_url") or payload.get("recovery_url"),
            image_path=payload.get("image_path") or payload.get("bundled_image_path"),
            provision_command=payload.get("provision_command") or payload.get("launcher_path"),
            byo_user_supplied=bool(payload.get("byo_user_supplied", False)),
            host_os=effective_host,
            layer="schema",
        )

    def enforce_runtime_policy(
        self,
        *,
        os_family: Optional[str] = None,
        auto_download: bool = False,
        bundled_image: bool = False,
        provision_os: bool = False,
        image_url: Optional[str] = None,
        image_path: Optional[str] = None,
        provision_command: Optional[str] = None,
        byo_user_supplied: bool = False,
        host_os: Optional[str] = None,
        layer: str = "runtime",
    ) -> None:
        """런타임 실행 계층에서 비(非)애플 호스트 macOS 자동 페치·프로비저닝·번들 내장을 100% 하드 블록한다."""
        effective_host = normalize_host_os(host_os if host_os is not None else self.host_os)
        if effective_host == "darwin":
            return

        is_macos = self._is_macos_family(os_family)

        # 1) URL·이미지 경로·명령 문자열 내 Apple 복구 URL / .ipsw / BaseSystem.dmg / fetch-macos 탐지
        for field_name, val in (
            ("image_url", image_url),
            ("image_path", image_path),
            ("provision_command", provision_command),
        ):
            hit = self._contains_macos_provision_artifact(val)
            if hit is not None:
                raise VmBridgeRefusal(
                    "VM_EULA_MACOS_PROVISION_FORBIDDEN",
                    f"{layer} blocked macOS provisioning artifact ({hit}) in {field_name} on non-Apple host ({effective_host})",
                    extra={"layer": layer, "host_os": effective_host, "field": field_name, "hit": hit},
                )

        # 2) os_family가 macOS/Darwin 계열인 경우 자동 다운로드·번들 내장·프로비저닝·비BYO 실행 전부 차단
        if is_macos:
            if auto_download or bundled_image or provision_os or not byo_user_supplied:
                raise VmBridgeRefusal(
                    "VM_EULA_MACOS_PROVISION_FORBIDDEN",
                    (
                        f"{layer} blocked macOS guest provisioning/auto-download/bundling on non-Apple host "
                        f"({effective_host}): os_family={os_family!r}, auto_download={auto_download}, "
                        f"bundled_image={bundled_image}, provision_os={provision_os}, "
                        f"byo_user_supplied={byo_user_supplied}"
                    ),
                    extra={
                        "layer": layer,
                        "host_os": effective_host,
                        "os_family": os_family,
                        "auto_download": auto_download,
                        "bundled_image": bundled_image,
                        "provision_os": provision_os,
                    },
                )


# =============================================================================
# 4. 17필드 JOB SHA-256 지문 · 독립 증인 SQLite CAS · R3 도장 결재 원장
# =============================================================================


def compute_job_17_digest(
    *,
    effect_id: str,
    verb: str,
    cls: str,
    matter: str,
    to: Sequence[str],
    via: str = "vm_bridge",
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
    """sallim_os/gate.py 17필드 JOB 정규화 JSON SHA-256 지문을 계산한다."""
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
    assert set(job.keys()) == set(JOB_FIELDS)
    canonical = json.dumps(job, ensure_ascii=False, sort_keys=True, separators=(",", ":")).encode("utf-8")
    return hashlib.sha256(canonical).hexdigest(), job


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


class IndependentVmWitness:
    """메인 결재 원장과 물리적으로 분리된 독립 증인 SQLite CAS 저장소."""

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

    def reserve_before_register(self, slot_key: str, effect_id: str, digest: str) -> WitnessClaimResult:
        """BYO 외부 런타임 등록 직전 CAS로 slot_key를 단조 선점한다."""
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
                    slot_key=str(existing["slot_key"]),
                    effect_id=str(existing["effect_id"]),
                    digest=str(existing["digest"]),
                    state=str(existing["state"]),
                    reason=f"slot_already_claimed(state={existing['state']}, effect={existing['effect_id']})",
                )

            last = conn.execute("SELECT curr_hash FROM witness_claim ORDER BY seq DESC LIMIT 1").fetchone()
            prev_hash = str(last["curr_hash"]) if last else "0" * 64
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

    def verify_hash_chain(self) -> bool:
        """증인 테이블 전체 SHA-256 해시 체인 무결성을 검증한다."""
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
                    f"{row['prev_hash']}|{row['slot_key']}|{row['effect_id']}|"
                    f"{row['digest']}|{row['claimed_at']}"
                ).encode("utf-8")
                expected_curr = hashlib.sha256(payload).hexdigest()
                if not hmac.compare_digest(expected_curr, row["curr_hash"]):
                    return False
                expected_prev = row["curr_hash"]
            return True
        finally:
            conn.close()

    def count_claims(self) -> int:
        conn = self._connect()
        try:
            return int(conn.execute("SELECT COUNT(*) FROM witness_claim").fetchone()[0])
        finally:
            conn.close()


SEAL_LEDGER_SCHEMA = """
PRAGMA journal_mode = WAL;
PRAGMA synchronous = FULL;
PRAGMA foreign_keys = ON;

CREATE TABLE IF NOT EXISTS vm_seal_effects (
    effect_id TEXT PRIMARY KEY,
    verb TEXT NOT NULL,
    cls TEXT NOT NULL,
    runtime_id TEXT NOT NULL,
    slot_key TEXT NOT NULL,
    digest TEXT NOT NULL,
    face TEXT NOT NULL,
    job_json TEXT NOT NULL,
    spec_json TEXT NOT NULL,
    state TEXT NOT NULL CHECK (state IN ('proposed', 'sealed', 'consumed', 'expired')),
    voice TEXT NOT NULL DEFAULT '',
    seal_nonce TEXT NOT NULL DEFAULT '',
    seal_proof_hash TEXT NOT NULL DEFAULT '',
    used INTEGER NOT NULL DEFAULT 0 CHECK (used IN (0, 1)),
    proposed_at INTEGER NOT NULL,
    sealed_at INTEGER NOT NULL DEFAULT 0,
    expires_at INTEGER NOT NULL DEFAULT 0,
    consumed_at INTEGER NOT NULL DEFAULT 0
) STRICT;
"""


@dataclass(frozen=True)
class RuntimeRegistrationProposal:
    effect_id: str
    verb: str
    cls: str
    runtime_id: str
    slot_key: str
    digest: str
    face: str
    job: Dict[str, Any]
    spec: Dict[str, Any]
    proposed_at: int

    def to_dict(self) -> Dict[str, Any]:
        return {
            "effect_id": self.effect_id,
            "verb": self.verb,
            "cls": self.cls,
            "runtime_id": self.runtime_id,
            "slot_key": self.slot_key,
            "digest": self.digest,
            "face": self.face,
            "job": self.job,
            "spec": self.spec,
            "proposed_at": self.proposed_at,
        }


@dataclass(frozen=True)
class SealToken:
    effect_id: str
    verb: str
    digest: str
    seal_proof: str
    sealed_at: int
    expires_at: int


class VmBridgeSealLedger:
    """BYO 외부 런타임 등록용 R3 도장(Seal) 결재 원장."""

    def __init__(
        self,
        db_path: str | Path,
        *,
        hmac_secret: Optional[bytes] = None,
        seal_ttl_seconds: int = DEFAULT_SEAL_TTL_SECONDS,
    ) -> None:
        self.db_path = Path(db_path)
        self.db_path.parent.mkdir(parents=True, exist_ok=True)
        self._hmac_secret = hmac_secret if hmac_secret is not None else secrets.token_bytes(32)
        self.seal_ttl_seconds = int(seal_ttl_seconds)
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
            conn.executescript(SEAL_LEDGER_SCHEMA)
        finally:
            conn.close()

    def _compute_seal_proof(self, effect_id: str, digest: str, nonce: str, sealed_at: int) -> str:
        msg = f"kordel-vm-r3-seal|{effect_id}|{digest}|{nonce}|{sealed_at}".encode("utf-8")
        return hmac.new(self._hmac_secret, msg, hashlib.sha256).hexdigest()

    def create_proposal(
        self,
        *,
        runtime_id: str,
        slot_key: str,
        spec: Dict[str, Any],
        face: str,
        verb: str = DEFAULT_REGISTER_VERB,
        matter: str = "vm_bridge",
        occurrence: str = "",
        purpose: str = "Register user-installed BYO external guest runtime",
        now: Optional[int] = None,
    ) -> RuntimeRegistrationProposal:
        ts = int(now if now is not None else time.time())
        effect_id = f"eff_vm_{secrets.token_hex(8)}"
        salt = secrets.token_hex(8)
        digest, job = compute_job_17_digest(
            effect_id=effect_id,
            verb=verb,
            cls="R3",
            matter=matter,
            to=[runtime_id, str(spec.get("qmp_endpoint", "")), str(spec.get("stream_endpoint", ""))],
            via="external_guest_runtime_bridge",
            occ=occurrence or slot_key,
            purpose=purpose,
            carried=[
                {"k": "runtime_flavor", "v": str(spec.get("runtime_flavor", ""))},
                {"k": "os_family", "v": str(spec.get("os_family", ""))},
                {"k": "vgpu_backend", "v": str(spec.get("vgpu_backend", ""))},
            ],
            text_form="r3_seal_card",
            text_body=face,
            files=[str(spec["launcher_path"])] if spec.get("launcher_path") else [],
            at=str(ts),
            until=str(ts + self.seal_ttl_seconds),
            amount=0,
            again="once",
            epoch=1,
            salt=salt,
        )

        conn = self._connect()
        try:
            conn.execute("BEGIN IMMEDIATE")
            conn.execute(
                """
                INSERT INTO vm_seal_effects(
                    effect_id, verb, cls, runtime_id, slot_key, digest, face,
                    job_json, spec_json, state, proposed_at
                )
                VALUES (?, ?, 'R3', ?, ?, ?, ?, ?, ?, 'proposed', ?)
                """,
                (
                    effect_id,
                    verb,
                    runtime_id,
                    slot_key,
                    digest,
                    face,
                    json.dumps(job, ensure_ascii=False, sort_keys=True),
                    json.dumps(spec, ensure_ascii=False, sort_keys=True),
                    ts,
                ),
            )
            conn.execute("COMMIT")
        except Exception:
            try:
                conn.execute("ROLLBACK")
            except sqlite3.Error:
                pass
            raise
        finally:
            conn.close()

        return RuntimeRegistrationProposal(
            effect_id=effect_id,
            verb=verb,
            cls="R3",
            runtime_id=runtime_id,
            slot_key=slot_key,
            digest=digest,
            face=face,
            job=job,
            spec=dict(spec),
            proposed_at=ts,
        )

    def approve_with_seal(
        self,
        effect_id: str,
        *,
        seen_face: str,
        voice: str = "seal",
        now: Optional[int] = None,
    ) -> SealToken:
        """본체 네이티브 R3 도장(voice='seal')으로 결재를 승인하고 1회성 HMAC seal_proof를 발급한다."""
        if voice != "seal":
            raise VmBridgeRefusal(
                "VM_SEAL_REQUIRED",
                f"R3 approval requires native voice='seal', got voice={voice!r}",
            )
        ts = int(now if now is not None else time.time())
        expires_at = ts + self.seal_ttl_seconds
        nonce = secrets.token_hex(16)

        conn = self._connect()
        try:
            conn.execute("BEGIN IMMEDIATE")
            row = conn.execute(
                "SELECT * FROM vm_seal_effects WHERE effect_id = ?",
                (effect_id,),
            ).fetchone()
            if row is None:
                conn.execute("ROLLBACK")
                raise VmBridgeRefusal("VM_SEAL_INVALID", f"unknown effect_id: {effect_id}")
            if row["state"] != "proposed":
                conn.execute("ROLLBACK")
                raise VmBridgeRefusal(
                    "VM_SEAL_INVALID",
                    f"effect {effect_id} cannot be sealed from state={row['state']!r}",
                )
            if seen_face != row["face"]:
                conn.execute("ROLLBACK")
                raise VmBridgeRefusal("VM_FACE_MISMATCH", "seen_face does not match proposal face")

            proof = self._compute_seal_proof(effect_id, str(row["digest"]), nonce, ts)
            proof_hash = hashlib.sha256(proof.encode("utf-8")).hexdigest()
            conn.execute(
                """
                UPDATE vm_seal_effects
                SET state = 'sealed', voice = 'seal', seal_nonce = ?, seal_proof_hash = ?,
                    sealed_at = ?, expires_at = ?
                WHERE effect_id = ?
                """,
                (nonce, proof_hash, ts, expires_at, effect_id),
            )
            conn.execute("COMMIT")
            return SealToken(
                effect_id=effect_id,
                verb=str(row["verb"]),
                digest=str(row["digest"]),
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
        expected_verb: str = DEFAULT_REGISTER_VERB,
        now: Optional[int] = None,
    ) -> Dict[str, Any]:
        """R3 도장 유효성·만료·HMAC·1회성을 원자 트랜잭션으로 검증하고 소비한다."""
        if not effect_id or not seal_proof or not isinstance(seal_proof, str):
            raise VmBridgeRefusal("VM_SEAL_REQUIRED", "missing effect_id or seal_proof")
        ts = int(now if now is not None else time.time())

        conn = self._connect()
        try:
            conn.execute("BEGIN IMMEDIATE")
            row = conn.execute(
                "SELECT * FROM vm_seal_effects WHERE effect_id = ?",
                (effect_id,),
            ).fetchone()
            if row is None:
                conn.execute("ROLLBACK")
                raise VmBridgeRefusal("VM_SEAL_INVALID", f"unknown effect_id: {effect_id}")
            if row["verb"] != expected_verb:
                conn.execute("ROLLBACK")
                raise VmBridgeRefusal(
                    "VM_SEAL_INVALID",
                    f"verb mismatch: expected {expected_verb!r}, got {row['verb']!r}",
                )
            if row["state"] == "proposed":
                conn.execute("ROLLBACK")
                raise VmBridgeRefusal("VM_SEAL_REQUIRED", f"effect {effect_id} has not been sealed yet")
            if row["used"] == 1 or row["state"] == "consumed":
                conn.execute("ROLLBACK")
                raise VmBridgeRefusal("VM_SEAL_INVALID", f"effect {effect_id} seal_proof already consumed")
            if row["state"] != "sealed" or row["voice"] != "seal":
                conn.execute("ROLLBACK")
                raise VmBridgeRefusal("VM_SEAL_REQUIRED", f"effect {effect_id} is not natively sealed")
            if ts > int(row["expires_at"]):
                conn.execute(
                    "UPDATE vm_seal_effects SET state = 'expired' WHERE effect_id = ?",
                    (effect_id,),
                )
                conn.execute("COMMIT")
                raise VmBridgeRefusal("VM_SEAL_EXPIRED", f"effect {effect_id} expired at {row['expires_at']}")

            expected_proof = self._compute_seal_proof(
                effect_id, str(row["digest"]), str(row["seal_nonce"]), int(row["sealed_at"])
            )
            provided_hash = hashlib.sha256(seal_proof.encode("utf-8")).hexdigest()
            if not (
                hmac.compare_digest(expected_proof, seal_proof)
                and hmac.compare_digest(provided_hash, str(row["seal_proof_hash"]))
            ):
                conn.execute("ROLLBACK")
                raise VmBridgeRefusal("VM_SEAL_INVALID", "HMAC seal_proof verification failed")

            conn.execute(
                """
                UPDATE vm_seal_effects
                SET used = 1, state = 'consumed', consumed_at = ?
                WHERE effect_id = ? AND used = 0 AND state = 'sealed'
                """,
                (ts, effect_id),
            )
            conn.execute("COMMIT")
            return {
                "effect_id": str(row["effect_id"]),
                "verb": str(row["verb"]),
                "runtime_id": str(row["runtime_id"]),
                "slot_key": str(row["slot_key"]),
                "digest": str(row["digest"]),
                "face": str(row["face"]),
                "job": json.loads(row["job_json"]),
                "spec": json.loads(row["spec_json"]),
            }
        except Exception:
            try:
                conn.execute("ROLLBACK")
            except sqlite3.Error:
                pass
            raise
        finally:
            conn.close()


# =============================================================================
# 5. QEMU QMP 클라이언트 & 생명주기·동면·vGPU 제어기
#    (`QmpClient`, `VgpuProfile`, `Tier3RuntimeStagingConfig`, `GuestRuntimeLifecycleController`)
# =============================================================================


class QmpClient:
    """표준 라이브러리 `socket` 기반 QEMU Machine Protocol(QMP) JSON 클라이언트.

    Unix Domain Socket 및 Loopback TCP를 지원하며, 비동기 QMP 이벤트 라인(`{"event": ...}`)을
    자동 분리·보관하면서 동기 응답(`{"return": ...}` / `{"error": ...}`)을 정확히 수신한다.
    """

    def __init__(self, endpoint: str, *, timeout: float = 3.0) -> None:
        parse_local_endpoint(endpoint)  # 생성 시점에 로컬 전용 검증
        self.endpoint = endpoint
        self.timeout = float(timeout)
        self._lock = threading.RLock()
        self._sock: Optional[socket.socket] = None
        self._buffer = bytearray()
        self.greeting: Optional[Dict[str, Any]] = None
        self.events: List[Dict[str, Any]] = []
        self.command_history: List[str] = []

    def _read_json_line(self) -> Dict[str, Any]:
        assert self._sock is not None
        while True:
            nl_idx = self._buffer.find(b"\n")
            if nl_idx != -1:
                raw_line = bytes(self._buffer[:nl_idx]).strip()
                del self._buffer[: nl_idx + 1]
                if not raw_line:
                    continue
                try:
                    msg = json.loads(raw_line.decode("utf-8"))
                except (UnicodeDecodeError, json.JSONDecodeError) as exc:
                    raise VmBridgeRefusal("VM_QMP_PROTOCOL_ERROR", f"malformed QMP JSON: {exc}") from exc
                if not isinstance(msg, dict):
                    raise VmBridgeRefusal("VM_QMP_PROTOCOL_ERROR", "QMP line was not a JSON object")
                return msg
            try:
                chunk = self._sock.recv(4096)
            except OSError as exc:
                raise VmBridgeRefusal("VM_QMP_PROTOCOL_ERROR", f"QMP recv failed: {exc}") from exc
            if not chunk:
                raise VmBridgeRefusal("VM_QMP_PROTOCOL_ERROR", "QMP socket closed unexpectedly")
            self._buffer.extend(chunk)

    def _send_json_line(self, payload: Dict[str, Any]) -> None:
        assert self._sock is not None
        encoded = (json.dumps(payload, separators=(",", ":")) + "\r\n").encode("utf-8")
        try:
            self._sock.sendall(encoded)
        except OSError as exc:
            raise VmBridgeRefusal("VM_QMP_PROTOCOL_ERROR", f"QMP send failed: {exc}") from exc

    def connect(self) -> Dict[str, Any]:
        with self._lock:
            if self._sock is not None:
                return self.greeting or {}
            try:
                self._sock = connect_local_endpoint(self.endpoint, timeout=self.timeout)
                self._buffer.clear()
                greeting = self._read_json_line()
                if "QMP" not in greeting:
                    raise VmBridgeRefusal("VM_QMP_PROTOCOL_ERROR", f"missing QMP greeting: {greeting}")
                self.greeting = greeting
                # QMP 필수 기능 협상: {"execute": "qmp_capabilities"}
                self._send_json_line({"execute": "qmp_capabilities"})
                self.command_history.append("qmp_capabilities")
                self._wait_for_return()
                return greeting
            except Exception:
                self.close()
                raise

    def _wait_for_return(self) -> Any:
        while True:
            msg = self._read_json_line()
            if "event" in msg:
                self.events.append(msg)
                continue
            if "error" in msg:
                raise VmBridgeRefusal("VM_QMP_PROTOCOL_ERROR", f"QMP error response: {msg['error']}")
            if "return" in msg:
                return msg["return"]
            raise VmBridgeRefusal("VM_QMP_PROTOCOL_ERROR", f"unexpected QMP message: {msg}")

    def execute(self, command: str, arguments: Optional[Dict[str, Any]] = None) -> Any:
        with self._lock:
            if self._sock is None:
                self.connect()
            payload: Dict[str, Any] = {"execute": command}
            if arguments:
                payload["arguments"] = dict(arguments)
            try:
                self._send_json_line(payload)
                self.command_history.append(command)
                return self._wait_for_return()
            except VmBridgeRefusal:
                self.close()
                raise

    def query_status(self) -> Dict[str, Any]:
        res = self.execute("query-status")
        return res if isinstance(res, dict) else {"status": str(res)}

    def stop(self) -> Any:
        return self.execute("stop")

    def cont(self) -> Any:
        return self.execute("cont")

    def system_powerdown(self) -> Any:
        return self.execute("system_powerdown")

    def quit(self) -> Any:
        try:
            return self.execute("quit")
        finally:
            self.close()

    def close(self) -> None:
        with self._lock:
            sock = self._sock
            self._sock = None
            self._buffer.clear()
            if sock is not None:
                try:
                    sock.close()
                except OSError:
                    pass


@dataclass(frozen=True)
class VgpuProfile:
    """게스트 런타임 vGPU 가속 프로파일 (`virtio_vulkan` / `metal_host`)."""

    backend: str
    host_os: str
    memory_mb: int = 4096
    vram_mb: int = 512
    headless_egl: bool = True
    zero_copy_dmabuf: bool = True
    qemu_args: Tuple[str, ...] = ()

    @classmethod
    def for_host(
        cls,
        *,
        host_os: Optional[str] = None,
        backend: Optional[str] = None,
        memory_mb: int = 4096,
        vram_mb: int = 512,
    ) -> "VgpuProfile":
        norm_host = normalize_host_os(host_os)
        chosen = backend if backend is not None else ("metal_host" if norm_host == "darwin" else "virtio_vulkan")
        if chosen not in ALLOWED_VGPU_BACKENDS:
            raise VmBridgeRefusal(
                "VM_INVALID_REQUEST",
                f"unsupported vgpu_backend={chosen!r}; allowed={sorted(ALLOWED_VGPU_BACKENDS)}",
            )
        if chosen == "virtio_vulkan":
            args = (
                "-device",
                "virtio-vga-gl,venus=on,blob=true,hostmem=512M",
                "-display",
                "egl-headless,gl=on",
            )
            return cls(
                backend="virtio_vulkan",
                host_os=norm_host,
                memory_mb=memory_mb,
                vram_mb=vram_mb,
                headless_egl=True,
                zero_copy_dmabuf=True,
                qemu_args=args,
            )
        args = (
            "-accel",
            "hvf",
            "-device",
            "virtio-gpu-gl-pci",
            "-display",
            "none",
        )
        return cls(
            backend="metal_host",
            host_os=norm_host,
            memory_mb=memory_mb,
            vram_mb=vram_mb,
            headless_egl=False,
            zero_copy_dmabuf=True,
            qemu_args=args,
        )

    def to_dict(self) -> Dict[str, Any]:
        return {
            "backend": self.backend,
            "host_os": self.host_os,
            "memory_mb": self.memory_mb,
            "vram_mb": self.vram_mb,
            "headless_egl": self.headless_egl,
            "zero_copy_dmabuf": self.zero_copy_dmabuf,
            "qemu_args": list(self.qemu_args),
        }


@dataclass(frozen=True)
class Tier3RuntimeStagingConfig:
    """`proto_exe_installer`의 Tier 3 `winapps_seamless.json`에서 자동 생성된 격리 실행 구성."""

    app_id: str
    display_name: str
    runtime_slot: str
    delegation_mode: str
    seamless_protocol: str
    vgpu_profile: VgpuProfile
    idle_pause_seconds: float
    staging_root: str
    inbox_dir: str
    outbox_dir: str
    quarantined_installer: str
    rdp_profile: str
    detected_kernel_drivers: Tuple[str, ...]
    detected_kernel_antitamper: Tuple[str, ...]
    host_ledger_mounted: bool
    host_keychain_mounted: bool
    wine_bypassed: bool

    def to_dict(self) -> Dict[str, Any]:
        return {
            "app_id": self.app_id,
            "display_name": self.display_name,
            "runtime_slot": self.runtime_slot,
            "delegation_mode": self.delegation_mode,
            "seamless_protocol": self.seamless_protocol,
            "vgpu_profile": self.vgpu_profile.to_dict(),
            "idle_pause_seconds": self.idle_pause_seconds,
            "staging_root": self.staging_root,
            "inbox_dir": self.inbox_dir,
            "outbox_dir": self.outbox_dir,
            "quarantined_installer": self.quarantined_installer,
            "rdp_profile": self.rdp_profile,
            "detected_kernel_drivers": list(self.detected_kernel_drivers),
            "detected_kernel_antitamper": list(self.detected_kernel_antitamper),
            "host_ledger_mounted": self.host_ledger_mounted,
            "host_keychain_mounted": self.host_keychain_mounted,
            "wine_bypassed": self.wine_bypassed,
        }


def load_tier3_winapps_manifest(
    manifest_path: str | Path,
    *,
    staging_base_dir: str | Path,
    host_os: Optional[str] = None,
    vgpu_backend: Optional[str] = None,
    idle_pause_seconds: float = DEFAULT_IDLE_PAUSE_SECONDS,
) -> Tier3RuntimeStagingConfig:
    """`proto_exe_installer`가 생성한 `winapps_seamless.json`을 읽고 격리 스테이징 구성을 생성한다."""
    path = Path(manifest_path)
    if not path.is_file():
        raise VmBridgeRefusal("VM_MANIFEST_INVALID", f"manifest file not found: {path}")
    try:
        raw = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as exc:
        raise VmBridgeRefusal("VM_MANIFEST_INVALID", f"failed to parse manifest JSON: {exc}") from exc

    if not isinstance(raw, dict):
        raise VmBridgeRefusal("VM_MANIFEST_INVALID", "manifest root must be a JSON object")

    delegation_mode = str(raw.get("delegation_mode", ""))
    if delegation_mode != "kvm_winapps_seamless":
        raise VmBridgeRefusal(
            "VM_MANIFEST_INVALID",
            f"unsupported delegation_mode={delegation_mode!r}; expected 'kvm_winapps_seamless'",
        )

    vm_iso = raw.get("vm_isolation")
    if not isinstance(vm_iso, dict):
        raise VmBridgeRefusal("VM_MANIFEST_INVALID", "missing vm_isolation block in winapps_seamless.json")

    if bool(vm_iso.get("host_ledger_mounted", True)):
        raise VmBridgeRefusal(
            "VM_HOST_MOUNT_FORBIDDEN",
            "winapps_seamless.json requested host_ledger_mounted=true",
        )
    if bool(vm_iso.get("host_keychain_mounted", True)):
        raise VmBridgeRefusal(
            "VM_HOST_MOUNT_FORBIDDEN",
            "winapps_seamless.json requested host_keychain_mounted=true",
        )

    app_id = _validate_identifier(str(raw.get("app_id", "")), "app_id")
    display_name = str(raw.get("display_name") or app_id)
    vgpu = VgpuProfile.for_host(host_os=host_os, backend=vgpu_backend)

    staging_root = Path(staging_base_dir) / "tier3_apps" / app_id
    inbox_dir = staging_root / "inbox"
    outbox_dir = staging_root / "outbox"
    inbox_dir.mkdir(parents=True, exist_ok=True)
    outbox_dir.mkdir(parents=True, exist_ok=True)

    return Tier3RuntimeStagingConfig(
        app_id=app_id,
        display_name=display_name,
        runtime_slot=OFFICIAL_DEFAULT_RUNTIME_ID,
        delegation_mode=delegation_mode,
        seamless_protocol=str(vm_iso.get("seamless_protocol", "winapps_freerdp_remoteapp")),
        vgpu_profile=vgpu,
        idle_pause_seconds=float(idle_pause_seconds),
        staging_root=str(staging_root),
        inbox_dir=str(inbox_dir),
        outbox_dir=str(outbox_dir),
        quarantined_installer=str(raw.get("quarantined_installer", "")),
        rdp_profile=str(raw.get("rdp_profile", "")),
        detected_kernel_drivers=tuple(str(x) for x in raw.get("detected_kernel_drivers", ())),
        detected_kernel_antitamper=tuple(str(x) for x in raw.get("detected_kernel_antitamper", ())),
        host_ledger_mounted=False,
        host_keychain_mounted=False,
        wine_bypassed=bool(vm_iso.get("wine_bypassed", True)),
    )


class GuestRuntimeLifecycleController:
    """WSM식 `Idle Auto-Pause` 자동 동면 & 콜드 부팅 없는 즉시 깨우기 생명주기 제어기.

    상태 기계: `stopped` -> `running` <-> `paused` -> `stopped`.
    """

    def __init__(
        self,
        runtime_id: str,
        *,
        qmp_endpoint: Optional[str] = None,
        idle_pause_seconds: float = DEFAULT_IDLE_PAUSE_SECONDS,
        vgpu_profile: Optional[VgpuProfile] = None,
        host_os: Optional[str] = None,
        vgpu_backend: Optional[str] = None,
        managed_pid: Optional[int] = None,
        qmp_timeout: float = 3.0,
    ) -> None:
        self.runtime_id = _validate_identifier(runtime_id, "runtime_id")
        if idle_pause_seconds <= 0:
            raise VmBridgeRefusal("VM_INVALID_REQUEST", "idle_pause_seconds must be > 0")
        self.idle_pause_seconds = float(idle_pause_seconds)
        self.qmp_endpoint = qmp_endpoint
        self.qmp_client: Optional[QmpClient] = (
            QmpClient(qmp_endpoint, timeout=qmp_timeout) if qmp_endpoint else None
        )
        self.vgpu_profile = vgpu_profile or VgpuProfile.for_host(host_os=host_os, backend=vgpu_backend)
        self.managed_pid = managed_pid

        self._lock = threading.RLock()
        self._state: str = "stopped"
        self._active_windows: set[str] = set()
        self._idle_timer: Optional[threading.Timer] = None
        self._idle_timer_gen: int = 0
        self._closed: bool = False

        # 통계 및 관측 로그
        self.cold_boot_count: int = 0
        self.pause_count: int = 0
        self.wake_count: int = 0
        self.last_pause_method: str = ""
        self.last_wake_method: str = ""
        self.last_wake_latency_ms: float = 0.0
        self.last_state_change_at: float = time.time()
        self.lifecycle_events: List[Dict[str, Any]] = []
        self.tier3_configs: Dict[str, Tier3RuntimeStagingConfig] = {}

    @property
    def state(self) -> str:
        with self._lock:
            return self._state

    @property
    def active_window_count(self) -> int:
        with self._lock:
            return len(self._active_windows)

    def _record_event(self, event: str, **details: Any) -> None:
        self.lifecycle_events.append(
            {
                "ts": round(time.time(), 4),
                "runtime_id": self.runtime_id,
                "event": event,
                "state": self._state,
                **details,
            }
        )

    def _cancel_idle_timer_locked(self) -> None:
        self._idle_timer_gen += 1
        if self._idle_timer is not None:
            self._idle_timer.cancel()
            self._idle_timer = None

    def _schedule_idle_timer_locked(self) -> None:
        self._cancel_idle_timer_locked()
        if self._closed or self._state != "running" or len(self._active_windows) > 0:
            return
        gen = self._idle_timer_gen
        timer = threading.Timer(self.idle_pause_seconds, self._on_idle_timeout, args=(gen,))
        timer.daemon = True
        self._idle_timer = timer
        timer.start()

    def _on_idle_timeout(self, expected_gen: int) -> None:
        with self._lock:
            if self._closed or expected_gen != self._idle_timer_gen:
                return
            if self._state != "running" or len(self._active_windows) > 0:
                return
            self._idle_timer = None
            try:
                self._pause_locked(reason="idle_auto_pause")
            except Exception as exc:  # pragma: no cover - defensive logging
                self._record_event("idle_pause_error", error=str(exc))

    def start(self) -> Dict[str, Any]:
        """런타임을 `stopped` -> `running` 상태로 기동(또는 연결)한다."""
        with self._lock:
            if self._state == "running":
                return self.status()
            if self._state == "paused":
                return self.resume(reason="start_on_paused")

            if self.qmp_client is not None:
                self.qmp_client.connect()
                st = self.qmp_client.query_status()
                if st.get("status") == "paused":
                    self.qmp_client.cont()
            elif self.managed_pid is not None:
                os.kill(self.managed_pid, signal.SIGCONT)

            self._state = "running"
            self.cold_boot_count += 1
            self.last_state_change_at = time.time()
            self._record_event("started", cold_boot_count=self.cold_boot_count)
            return self.status()

    def _pause_locked(self, *, reason: str = "manual") -> Dict[str, Any]:
        if self._state == "paused":
            return self.status()
        if self._state != "running":
            raise VmBridgeRefusal(
                "VM_RUNTIME_STATE_INVALID",
                f"cannot pause runtime {self.runtime_id} from state={self._state!r}",
            )
        self._cancel_idle_timer_locked()

        method = "state_only"
        if self.qmp_client is not None:
            try:
                self.qmp_client.stop()
                method = "qmp_stop"
            except VmBridgeRefusal:
                if self.managed_pid is not None:
                    os.kill(self.managed_pid, signal.SIGSTOP)
                    method = "sigstop_fallback"
                else:
                    raise
        elif self.managed_pid is not None:
            os.kill(self.managed_pid, signal.SIGSTOP)
            method = "sigstop_fallback"

        self._state = "paused"
        self.pause_count += 1
        self.last_pause_method = method
        self.last_state_change_at = time.time()
        self._record_event("paused", reason=reason, method=method, pause_count=self.pause_count)
        return self.status()

    def pause(self, *, reason: str = "manual") -> Dict[str, Any]:
        with self._lock:
            return self._pause_locked(reason=reason)

    def resume(self, *, reason: str = "demand") -> Dict[str, Any]:
        """`paused` 동면 상태의 런타임을 콜드 부팅 없이 즉시 `running`으로 깨운다."""
        with self._lock:
            if self._state == "running":
                return self.status()
            if self._state != "paused":
                raise VmBridgeRefusal(
                    "VM_RUNTIME_STATE_INVALID",
                    f"cannot resume runtime {self.runtime_id} from state={self._state!r}",
                )

            t0 = time.perf_counter()
            method = "state_only"
            if self.qmp_client is not None:
                try:
                    self.qmp_client.cont()
                    method = "qmp_cont"
                except VmBridgeRefusal:
                    if self.managed_pid is not None:
                        os.kill(self.managed_pid, signal.SIGCONT)
                        method = "sigcont_fallback"
                    else:
                        raise
            elif self.managed_pid is not None:
                os.kill(self.managed_pid, signal.SIGCONT)
                method = "sigcont_fallback"

            latency_ms = (time.perf_counter() - t0) * 1000.0
            self._state = "running"
            self.wake_count += 1
            self.last_wake_method = method
            self.last_wake_latency_ms = round(latency_ms, 3)
            self.last_state_change_at = time.time()
            self._record_event(
                "resumed",
                reason=reason,
                method=method,
                wake_count=self.wake_count,
                wake_latency_ms=self.last_wake_latency_ms,
            )
            return self.status()

    def ensure_running(self, *, reason: str = "window_request") -> Dict[str, Any]:
        """`stopped`면 기동하고, `paused`면 콜드 부팅 없이 즉시 QMP `cont`로 깨운다."""
        with self._lock:
            self._cancel_idle_timer_locked()
            if self._state == "running":
                return self.status()
            if self._state == "paused":
                return self.resume(reason=reason)
            return self.start()

    def notify_window_opened(self, window_id: str) -> None:
        with self._lock:
            self.ensure_running(reason=f"open_window:{window_id}")
            self._active_windows.add(window_id)
            self._cancel_idle_timer_locked()

    def notify_window_closed(self, window_id: str) -> None:
        with self._lock:
            self._active_windows.discard(window_id)
            if len(self._active_windows) == 0 and self._state == "running":
                self._schedule_idle_timer_locked()

    def notify_activity(self, *, reason: str = "ai_activity") -> None:
        with self._lock:
            self.ensure_running(reason=reason)
            if len(self._active_windows) == 0 and self._state == "running":
                self._schedule_idle_timer_locked()

    def stop_runtime(self, *, send_powerdown: bool = True) -> Dict[str, Any]:
        """런타임을 `stopped` 상태로 종료한다."""
        with self._lock:
            self._cancel_idle_timer_locked()
            self._active_windows.clear()
            if self._state == "stopped":
                if self.qmp_client is not None:
                    self.qmp_client.close()
                return self.status()

            if self.qmp_client is not None:
                try:
                    if self._state == "paused":
                        # paused 상태에서도 안전하게 종료 명령 수신하도록 cont 후 powerdown
                        self.qmp_client.cont()
                    if send_powerdown:
                        self.qmp_client.system_powerdown()
                except VmBridgeRefusal:
                    pass
                finally:
                    self.qmp_client.close()
            elif self.managed_pid is not None and self._state == "paused":
                try:
                    os.kill(self.managed_pid, signal.SIGCONT)
                except OSError:
                    pass

            self._state = "stopped"
            self.last_state_change_at = time.time()
            self._record_event("stopped")
            return self.status()

    def configure_from_tier3_manifest(
        self,
        manifest_path: str | Path,
        *,
        staging_base_dir: str | Path,
        host_os: Optional[str] = None,
        vgpu_backend: Optional[str] = None,
    ) -> Tier3RuntimeStagingConfig:
        """Tier 3 `winapps_seamless.json`을 읽어 vGPU·격리 스테이징 구성을 자동 생성·등록한다."""
        cfg = load_tier3_winapps_manifest(
            manifest_path,
            staging_base_dir=staging_base_dir,
            host_os=host_os or self.vgpu_profile.host_os,
            vgpu_backend=vgpu_backend or self.vgpu_profile.backend,
            idle_pause_seconds=self.idle_pause_seconds,
        )
        with self._lock:
            self.vgpu_profile = cfg.vgpu_profile
            self.tier3_configs[cfg.app_id] = cfg
            self._record_event(
                "tier3_manifest_loaded",
                app_id=cfg.app_id,
                vgpu_backend=cfg.vgpu_profile.backend,
            )
        return cfg

    def status(self) -> Dict[str, Any]:
        with self._lock:
            return {
                "runtime_id": self.runtime_id,
                "state": self._state,
                "active_window_count": len(self._active_windows),
                "active_windows": sorted(self._active_windows),
                "idle_pause_seconds": self.idle_pause_seconds,
                "cold_boot_count": self.cold_boot_count,
                "pause_count": self.pause_count,
                "wake_count": self.wake_count,
                "last_pause_method": self.last_pause_method,
                "last_wake_method": self.last_wake_method,
                "last_wake_latency_ms": self.last_wake_latency_ms,
                "vgpu_profile": self.vgpu_profile.to_dict(),
                "qmp_endpoint": self.qmp_endpoint,
                "tier3_apps": sorted(self.tier3_configs.keys()),
            }

    def close(self) -> None:
        with self._lock:
            self._closed = True
            self._cancel_idle_timer_locked()
            if self.qmp_client is not None:
                self.qmp_client.close()


# =============================================================================
# 6. NarrowChannelGate (호스트 드라이브 마운트 100% 금지 + 단일 파일 inbox/outbox)
# =============================================================================


@dataclass(frozen=True)
class StagedFileRecord:
    window_id: str
    direction: str  # "inbox" | "outbox"
    filename: str
    staged_path: str
    byte_size: int
    sha256: str
    staged_at: float

    def to_dict(self) -> Dict[str, Any]:
        return {
            "window_id": self.window_id,
            "direction": self.direction,
            "filename": self.filename,
            "staged_path": self.staged_path,
            "byte_size": self.byte_size,
            "sha256": self.sha256,
            "staged_at": self.staged_at,
        }


class NarrowChannelGate:
    """호스트 전체 드라이브 마운트를 100% 차단하고 명시 전달된 단일 파일 사본만
    창별 `inbox/`·`outbox/`로 교환하게 강제하는 좁은 파일 통로 게이트.
    """

    FORBIDDEN_PATH_TOKENS = (
        ".ssh",
        ".aws",
        ".gnupg",
        ".orca",
        ".codex",
        "keychain",
        "keychains",
        "kordel_ledger",
        "sallim_ledger",
        "ledger.db",
        "witness.db",
        "seal_ledger.db",
    )

    FORBIDDEN_DIR_NAMES = frozenset(
        {
            "documents",
            "desktop",
            "downloads",
            "pictures",
            "movies",
            "music",
            "keychains",
            ".ssh",
            ".aws",
            ".gnupg",
            ".orca",
            ".codex",
        }
    )

    def __init__(
        self,
        staging_root: str | Path,
        *,
        blocked_ledger_paths: Sequence[str | Path] = (),
        blocked_keychain_paths: Sequence[str | Path] = (),
        max_file_bytes: int = DEFAULT_MAX_STAGE_FILE_BYTES,
        max_files_per_window: int = DEFAULT_MAX_STAGE_FILES_PER_WINDOW,
    ) -> None:
        self.staging_root = Path(staging_root).resolve()
        self.staging_root.mkdir(parents=True, exist_ok=True)
        self.max_file_bytes = int(max_file_bytes)
        self.max_files_per_window = int(max_files_per_window)
        self._blocked_roots: List[Path] = []
        for p in (*blocked_ledger_paths, *blocked_keychain_paths):
            try:
                self._blocked_roots.append(Path(p).expanduser().resolve())
            except OSError:
                pass
        # 기본 시스템·사용자 민감 경로도 차단 목록에 포함
        home = Path.home().resolve()
        for rel in ("Documents", ".ssh", ".aws", ".gnupg", ".codex", ".orca", "Library/Keychains"):
            self._blocked_roots.append((home / rel).resolve())

    def _is_within(self, child: Path, parent: Path) -> bool:
        try:
            child.relative_to(parent)
            return True
        except ValueError:
            return False

    def assert_mount_allowed(self, host_path: str | Path) -> None:
        """게스트 마운트 요청은 좁은 통로(`staging_root` 하위 창별 inbox/outbox) 외 100% 금지한다."""
        raw = str(host_path).strip()
        if not raw:
            raise VmBridgeRefusal("VM_HOST_MOUNT_FORBIDDEN", "empty host mount path forbidden")

        # 명시적 금지 패턴(~, /, C:\, Documents, 장부 DB, 키체인 등)
        low = raw.lower()
        if (
            raw in ("/", "~", "~/", ".", "..")
            or raw.startswith("~/")
            or re.match(r"^[a-zA-Z]:[\\/]", raw)
            or any(tok in low for tok in self.FORBIDDEN_PATH_TOKENS)
        ):
            raise VmBridgeRefusal(
                "VM_HOST_MOUNT_FORBIDDEN",
                f"forbidden host mount target blocked: {raw!r}",
            )

        resolved = Path(raw).expanduser().resolve()
        home = Path.home().resolve()
        if resolved == Path("/") or resolved == home or self._is_within(home, resolved):
            raise VmBridgeRefusal(
                "VM_HOST_MOUNT_FORBIDDEN",
                f"host root/home mount forbidden: {resolved}",
            )
        for part in resolved.parts:
            if part.lower() in self.FORBIDDEN_DIR_NAMES:
                raise VmBridgeRefusal(
                    "VM_HOST_MOUNT_FORBIDDEN",
                    f"sensitive host directory mount forbidden: {resolved}",
                )
        for blocked in self._blocked_roots:
            if resolved == blocked or self._is_within(resolved, blocked) or self._is_within(blocked, resolved):
                raise VmBridgeRefusal(
                    "VM_HOST_MOUNT_FORBIDDEN",
                    f"protected path mount forbidden: {resolved}",
                )

        # 오직 이 NarrowChannelGate가 소유한 staging_root 내부의 창별 inbox/outbox만 허용
        if not self._is_within(resolved, self.staging_root) or resolved == self.staging_root:
            raise VmBridgeRefusal(
                "VM_HOST_MOUNT_FORBIDDEN",
                f"arbitrary host path mount forbidden outside narrow channel: {resolved}",
            )
        rel_parts = resolved.relative_to(self.staging_root).parts
        if len(rel_parts) != 2 or rel_parts[1] not in ("inbox", "outbox"):
            raise VmBridgeRefusal(
                "VM_HOST_MOUNT_FORBIDDEN",
                f"only per-window inbox/outbox channels may be attached: {resolved}",
            )

    def _validate_filename(self, name: str) -> str:
        if not isinstance(name, str) or not name or "\x00" in name:
            raise VmBridgeRefusal("VM_PATH_TRAVERSAL_BLOCKED", "invalid staged filename")
        if "/" in name or "\\" in name or name in (".", "..") or ".." in name:
            raise VmBridgeRefusal("VM_PATH_TRAVERSAL_BLOCKED", f"path traversal in filename: {name!r}")
        if re.match(r"^[A-Za-z]:", name):
            raise VmBridgeRefusal("VM_PATH_TRAVERSAL_BLOCKED", f"drive prefix in filename: {name!r}")
        if any(ord(ch) < 32 for ch in name):
            raise VmBridgeRefusal("VM_PATH_TRAVERSAL_BLOCKED", "control character in filename")
        return name

    def _window_dirs(self, window_id: str) -> Tuple[Path, Path]:
        wid = _validate_identifier(window_id, "window_id")
        win_dir = self.staging_root / wid
        inbox = win_dir / "inbox"
        outbox = win_dir / "outbox"
        inbox.mkdir(parents=True, exist_ok=True)
        outbox.mkdir(parents=True, exist_ok=True)
        if win_dir.is_symlink() or inbox.is_symlink() or outbox.is_symlink():
            raise VmBridgeRefusal("VM_PATH_TRAVERSAL_BLOCKED", "symlink detected inside narrow channel")
        return inbox, outbox

    def _assert_source_not_sensitive(self, raw_src: Path, resolved_src: Path) -> None:
        raw_str = str(raw_src)
        low_raw = raw_str.lower()
        low_res = str(resolved_src).lower()
        for tok in self.FORBIDDEN_PATH_TOKENS:
            if tok in low_raw or tok in low_res:
                raise VmBridgeRefusal(
                    "VM_HOST_MOUNT_FORBIDDEN",
                    f"staging from sensitive Kordel/keychain/ledger path forbidden: {raw_src}",
                )
        for part in resolved_src.parts:
            if part.lower() in self.FORBIDDEN_DIR_NAMES:
                raise VmBridgeRefusal(
                    "VM_HOST_MOUNT_FORBIDDEN",
                    f"staging directly from sensitive directory forbidden: {raw_src}",
                )
        for blocked in self._blocked_roots:
            if resolved_src == blocked or self._is_within(resolved_src, blocked):
                raise VmBridgeRefusal(
                    "VM_HOST_MOUNT_FORBIDDEN",
                    f"staging from blocked sensitive path forbidden: {raw_src}",
                )
        # 시스템 민감 루트 차단
        for sys_root in ("/etc", "/private/etc", "/System", "/Library/Keychains"):
            sr = Path(sys_root)
            if sr.exists() and self._is_within(resolved_src, sr.resolve()):
                raise VmBridgeRefusal(
                    "VM_HOST_MOUNT_FORBIDDEN",
                    f"staging from system path forbidden: {raw_src}",
                )

    def _copy_regular_file_atomic(self, src: Path, dst: Path) -> Tuple[int, str]:
        """심볼릭 링크를 절대 따라가지 않고 단일 일반 파일 바이트 사본을 안전 복사한다."""
        if dst.is_symlink():
            raise VmBridgeRefusal("VM_PATH_TRAVERSAL_BLOCKED", f"destination is a symlink: {dst}")

        flags = os.O_RDONLY
        if hasattr(os, "O_NOFOLLOW"):
            flags |= os.O_NOFOLLOW
        try:
            fd = os.open(str(src), flags)
        except OSError as exc:
            raise VmBridgeRefusal("VM_PATH_TRAVERSAL_BLOCKED", f"cannot open source without symlink: {exc}") from exc

        hasher = hashlib.sha256()
        total = 0
        tmp_dst = dst.parent / f".{dst.name}.{secrets.token_hex(6)}.tmp"
        try:
            st = os.fstat(fd)
            if not stat.S_ISREG(st.st_mode):
                raise VmBridgeRefusal("VM_INVALID_REQUEST", f"only regular single files can be staged: {src}")
            if st.st_size > self.max_file_bytes:
                raise VmBridgeRefusal(
                    "VM_FILE_LIMIT_EXCEEDED",
                    f"file size {st.st_size} exceeds limit {self.max_file_bytes}",
                )

            out_flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL
            if hasattr(os, "O_NOFOLLOW"):
                out_flags |= os.O_NOFOLLOW
            out_fd = os.open(str(tmp_dst), out_flags, 0o600)
            try:
                while True:
                    chunk = os.read(fd, 65536)
                    if not chunk:
                        break
                    total += len(chunk)
                    if total > self.max_file_bytes:
                        raise VmBridgeRefusal(
                            "VM_FILE_LIMIT_EXCEEDED",
                            f"streamed file bytes exceeded limit {self.max_file_bytes}",
                        )
                    hasher.update(chunk)
                    os.write(out_fd, chunk)
            finally:
                os.close(out_fd)

            os.replace(str(tmp_dst), str(dst))
            return total, hasher.hexdigest()
        except Exception:
            try:
                if tmp_dst.exists():
                    tmp_dst.unlink()
            except OSError:
                pass
            raise
        finally:
            os.close(fd)

    def stage_file_to_guest(
        self,
        window_id: str,
        src_path: str | Path,
        *,
        target_name: Optional[str] = None,
    ) -> StagedFileRecord:
        """호스트의 단일 일반 파일 사본을 지정 창의 `inbox/`로 격리 전달한다."""
        raw_src = Path(src_path)
        if ".." in raw_src.parts:
            raise VmBridgeRefusal("VM_PATH_TRAVERSAL_BLOCKED", f"path traversal in src_path: {src_path}")
        if raw_src.is_symlink():
            raise VmBridgeRefusal("VM_PATH_TRAVERSAL_BLOCKED", f"symlink staging forbidden: {src_path}")
        if not raw_src.exists():
            raise VmBridgeRefusal("VM_INVALID_REQUEST", f"source file not found: {src_path}")
        if raw_src.is_dir():
            raise VmBridgeRefusal("VM_HOST_MOUNT_FORBIDDEN", f"directory staging/mount forbidden: {src_path}")

        resolved_src = raw_src.resolve()
        self._assert_source_not_sensitive(raw_src, resolved_src)

        inbox, _outbox = self._window_dirs(window_id)
        existing_count = sum(1 for p in inbox.iterdir() if p.is_file())
        if existing_count >= self.max_files_per_window:
            raise VmBridgeRefusal(
                "VM_FILE_LIMIT_EXCEEDED",
                f"window {window_id} inbox file limit ({self.max_files_per_window}) reached",
            )

        safe_name = self._validate_filename(target_name if target_name is not None else raw_src.name)
        dst = inbox / safe_name
        if not self._is_within(dst.resolve(), inbox.resolve()):
            raise VmBridgeRefusal("VM_PATH_TRAVERSAL_BLOCKED", f"destination escaped inbox: {safe_name}")

        byte_size, digest = self._copy_regular_file_atomic(raw_src, dst)
        return StagedFileRecord(
            window_id=window_id,
            direction="inbox",
            filename=safe_name,
            staged_path=str(dst),
            byte_size=byte_size,
            sha256=digest,
            staged_at=time.time(),
        )

    def write_guest_outbox_file(self, window_id: str, filename: str, content: bytes) -> StagedFileRecord:
        """게스트(또는 모의 게스트 창)가 결과물 단일 파일을 `outbox/`에 기록하는 헬퍼."""
        _inbox, outbox = self._window_dirs(window_id)
        safe_name = self._validate_filename(filename)
        if len(content) > self.max_file_bytes:
            raise VmBridgeRefusal("VM_FILE_LIMIT_EXCEEDED", "outbox file exceeds max_file_bytes")
        dst = outbox / safe_name
        if dst.is_symlink() or not self._is_within(dst.resolve(), outbox.resolve()):
            raise VmBridgeRefusal("VM_PATH_TRAVERSAL_BLOCKED", f"unsafe outbox destination: {safe_name}")
        dst.write_bytes(content)
        return StagedFileRecord(
            window_id=window_id,
            direction="outbox",
            filename=safe_name,
            staged_path=str(dst),
            byte_size=len(content),
            sha256=hashlib.sha256(content).hexdigest(),
            staged_at=time.time(),
        )

    def collect_file_from_guest(
        self,
        window_id: str,
        filename: str,
        dest_path: str | Path,
    ) -> StagedFileRecord:
        """게스트 창 `outbox/`의 단일 파일 사본을 검증 후 호스트 지정 파일로 회수한다."""
        _inbox, outbox = self._window_dirs(window_id)
        safe_name = self._validate_filename(filename)
        src = outbox / safe_name
        if src.is_symlink():
            raise VmBridgeRefusal("VM_PATH_TRAVERSAL_BLOCKED", f"outbox symlink escape blocked: {safe_name}")
        if not src.exists() or not src.is_file():
            raise VmBridgeRefusal("VM_INVALID_REQUEST", f"outbox file not found: {safe_name}")
        if not self._is_within(src.resolve(), outbox.resolve()):
            raise VmBridgeRefusal("VM_PATH_TRAVERSAL_BLOCKED", f"outbox path escaped channel: {safe_name}")

        dst = Path(dest_path)
        if ".." in dst.parts or dst.is_symlink():
            raise VmBridgeRefusal("VM_PATH_TRAVERSAL_BLOCKED", f"unsafe destination path: {dest_path}")
        dst.parent.mkdir(parents=True, exist_ok=True)
        resolved_dst = dst.resolve()
        self._assert_source_not_sensitive(dst, resolved_dst)

        byte_size, digest = self._copy_regular_file_atomic(src, dst)
        return StagedFileRecord(
            window_id=window_id,
            direction="outbox",
            filename=safe_name,
            staged_path=str(dst),
            byte_size=byte_size,
            sha256=digest,
            staged_at=time.time(),
        )

    def get_window_channels(self, window_id: str) -> Dict[str, str]:
        inbox, outbox = self._window_dirs(window_id)
        return {"inbox": str(inbox), "outbox": str(outbox)}


# =============================================================================
# 7. 개별 창 스트리밍 & AI 헤드리스 백그라운드 창 제어기
#    (`GuestWindow`, `WindowFrameCapture`, `WindowStreamClient`, `HeadlessWindowStreamController`)
# =============================================================================


@dataclass
class GuestWindow:
    window_id: str
    runtime_id: str
    app_id: str
    title: str
    width: int
    height: int
    visible_on_host: bool
    state: str = "open"
    host_surface_presented: bool = False
    created_at: float = field(default_factory=time.time)
    last_input_at: Optional[float] = None
    input_count: int = 0
    frame_seq: int = 0

    def to_dict(self) -> Dict[str, Any]:
        return {
            "window_id": self.window_id,
            "runtime_id": self.runtime_id,
            "app_id": self.app_id,
            "title": self.title,
            "width": self.width,
            "height": self.height,
            "visible_on_host": self.visible_on_host,
            "host_surface_presented": self.host_surface_presented,
            "state": self.state,
            "created_at": round(self.created_at, 4),
            "last_input_at": round(self.last_input_at, 4) if self.last_input_at else None,
            "input_count": self.input_count,
            "frame_seq": self.frame_seq,
        }


@dataclass(frozen=True)
class WindowFrameCapture:
    window_id: str
    runtime_id: str
    width: int
    height: int
    visible_on_host: bool
    frame_seq: int
    png_bytes: bytes
    png_sha256: str
    metadata: Dict[str, Any]

    def to_summary_dict(self, *, include_base64: bool = False) -> Dict[str, Any]:
        out: Dict[str, Any] = {
            "window_id": self.window_id,
            "runtime_id": self.runtime_id,
            "width": self.width,
            "height": self.height,
            "visible_on_host": self.visible_on_host,
            "frame_seq": self.frame_seq,
            "byte_size": len(self.png_bytes),
            "png_sha256": self.png_sha256,
            "metadata": self.metadata,
        }
        if include_base64:
            out["png_base64"] = base64.b64encode(self.png_bytes).decode("ascii")
        return out


class WindowStreamClient:
    """로컬 Unix Domain Socket / TCP Loopback 기반 게스트 개별 창 스트림 게이트웨이 클라이언트."""

    def __init__(self, endpoint: str, *, timeout: float = 3.0) -> None:
        parse_local_endpoint(endpoint)
        self.endpoint = endpoint
        self.timeout = float(timeout)
        self._lock = threading.RLock()

    def request(self, payload: Dict[str, Any]) -> Dict[str, Any]:
        with self._lock:
            sock: Optional[socket.socket] = None
            try:
                sock = connect_local_endpoint(self.endpoint, timeout=self.timeout)
                wire = (json.dumps(payload, ensure_ascii=False, separators=(",", ":")) + "\n").encode("utf-8")
                sock.sendall(wire)
                buf = bytearray()
                while True:
                    nl = buf.find(b"\n")
                    if nl != -1:
                        line = bytes(buf[:nl]).strip()
                        break
                    chunk = sock.recv(65536)
                    if not chunk:
                        raise VmBridgeRefusal("VM_STREAM_PROTOCOL_ERROR", "stream gateway closed connection")
                    buf.extend(chunk)
                resp = json.loads(line.decode("utf-8"))
                if not isinstance(resp, dict):
                    raise VmBridgeRefusal("VM_STREAM_PROTOCOL_ERROR", "invalid stream gateway JSON response")
                if not resp.get("ok", False):
                    err = str(resp.get("error", "stream_error"))
                    if err == "window_not_found":
                        raise VmBridgeRefusal("VM_WINDOW_NOT_FOUND", f"gateway window not found: {payload.get('window_id')}")
                    raise VmBridgeRefusal("VM_STREAM_PROTOCOL_ERROR", f"gateway rejected request: {err}")
                return resp
            except VmBridgeRefusal:
                raise
            except (OSError, json.JSONDecodeError, UnicodeDecodeError) as exc:
                raise VmBridgeRefusal("VM_STREAM_PROTOCOL_ERROR", f"stream gateway error: {exc}") from exc
            finally:
                if sock is not None:
                    try:
                        sock.close()
                    except OSError:
                        pass


class HeadlessWindowStreamController:
    """개별 창 스트리밍 + AI 헤드리스 백그라운드 조작(`visible_on_host=False`) 제어기.

    전체 게스트 바탕화면은 절대 노출하지 않으며, 모든 창 조작은 생명주기 제어기(`ensure_running`)
    및 `NarrowChannelGate`와 결합되어 동작한다.
    """

    def __init__(
        self,
        runtime_id: str,
        *,
        lifecycle: GuestRuntimeLifecycleController,
        stream_endpoint: str,
        narrow_channel: NarrowChannelGate,
        stream_timeout: float = 3.0,
    ) -> None:
        self.runtime_id = runtime_id
        self.lifecycle = lifecycle
        self.stream_client = WindowStreamClient(stream_endpoint, timeout=stream_timeout)
        self.narrow_channel = narrow_channel
        self._lock = threading.RLock()
        self._windows: Dict[str, GuestWindow] = {}

    def open_window(
        self,
        *,
        app_id: str,
        title: str,
        width: int = 800,
        height: int = 600,
        visible_on_host: bool = True,
        window_id: Optional[str] = None,
    ) -> GuestWindow:
        safe_app_id = _validate_identifier(app_id, "app_id")
        wid = _validate_identifier(
            window_id if window_id else f"win_{secrets.token_hex(6)}",
            "window_id",
        )
        if not (64 <= int(width) <= 7680 and 64 <= int(height) <= 4320):
            raise VmBridgeRefusal("VM_INVALID_REQUEST", f"invalid window dimensions: {width}x{height}")

        with self._lock:
            # 동면 상태라면 콜드 부팅 없이 즉시 깨운다
            self.lifecycle.ensure_running(reason=f"open_window:{wid}")
            channels = self.narrow_channel.get_window_channels(wid)
            resp = self.stream_client.request(
                {
                    "op": "open_window",
                    "window_id": wid,
                    "app_id": safe_app_id,
                    "title": str(title),
                    "width": int(width),
                    "height": int(height),
                    "visible_on_host": bool(visible_on_host),
                    "inbox_dir": channels["inbox"],
                    "outbox_dir": channels["outbox"],
                }
            )
            gw = GuestWindow(
                window_id=wid,
                runtime_id=self.runtime_id,
                app_id=safe_app_id,
                title=str(resp.get("title", title)),
                width=int(resp.get("width", width)),
                height=int(resp.get("height", height)),
                visible_on_host=bool(visible_on_host),
                host_surface_presented=bool(visible_on_host),
                state="open",
            )
            self._windows[wid] = gw
            self.lifecycle.notify_window_opened(wid)
            return gw

    def _require_open_window(self, window_id: str) -> GuestWindow:
        gw = self._windows.get(window_id)
        if gw is None or gw.state != "open":
            raise VmBridgeRefusal("VM_WINDOW_NOT_FOUND", f"open window not found: {window_id}")
        return gw

    def capture_window_frame(self, window_id: str) -> WindowFrameCapture:
        """개별 창 프레임버퍼를 PNG 바이트로 캡처하고 PNG 시그니처·IHDR·CRC를 검증한다."""
        with self._lock:
            gw = self._require_open_window(window_id)
            self.lifecycle.ensure_running(reason=f"capture_window:{window_id}")
            resp = self.stream_client.request({"op": "capture_frame", "window_id": window_id})
            b64 = resp.get("png_base64")
            if not isinstance(b64, str) or not b64:
                raise VmBridgeRefusal("VM_STREAM_PROTOCOL_ERROR", "gateway returned empty png_base64")
            try:
                png_bytes = base64.b64decode(b64, validate=True)
            except (ValueError, binascii.Error) as exc:
                raise VmBridgeRefusal("VM_STREAM_PROTOCOL_ERROR", f"invalid base64 PNG: {exc}") from exc

            validated = validate_png_bytes(png_bytes)
            gw.frame_seq = int(resp.get("frame_seq", gw.frame_seq + 1))
            meta = dict(validated["metadata"])
            if isinstance(resp.get("window_state"), dict):
                meta["window_state"] = resp["window_state"]

            return WindowFrameCapture(
                window_id=window_id,
                runtime_id=self.runtime_id,
                width=int(validated["width"]),
                height=int(validated["height"]),
                visible_on_host=gw.visible_on_host,
                frame_seq=gw.frame_seq,
                png_bytes=png_bytes,
                png_sha256=str(validated["sha256"]),
                metadata=meta,
            )

    def send_window_input(
        self,
        window_id: str,
        action: str,
        x: Optional[int] = None,
        y: Optional[int] = None,
        text: Optional[str] = None,
        key: Optional[str] = None,
    ) -> Dict[str, Any]:
        """개별 창(헤드리스 포함)에 클릭·한글 텍스트·키보드 입력 이벤트를 전달한다."""
        if action not in ALLOWED_INPUT_ACTIONS:
            raise VmBridgeRefusal(
                "VM_INVALID_REQUEST",
                f"unsupported input action={action!r}; allowed={sorted(ALLOWED_INPUT_ACTIONS)}",
            )
        with self._lock:
            gw = self._require_open_window(window_id)
            self.lifecycle.ensure_running(reason=f"send_input:{window_id}:{action}")
            if x is not None and not (0 <= int(x) <= gw.width):
                raise VmBridgeRefusal("VM_INVALID_REQUEST", f"x={x} out of window bounds [0, {gw.width}]")
            if y is not None and not (0 <= int(y) <= gw.height):
                raise VmBridgeRefusal("VM_INVALID_REQUEST", f"y={y} out of window bounds [0, {gw.height}]")

            resp = self.stream_client.request(
                {
                    "op": "send_input",
                    "window_id": window_id,
                    "action": action,
                    "x": int(x) if x is not None else None,
                    "y": int(y) if y is not None else None,
                    "text": text,
                    "key": key,
                }
            )
            gw.input_count += 1
            gw.last_input_at = time.time()
            return {
                "ok": True,
                "window_id": window_id,
                "runtime_id": self.runtime_id,
                "action": action,
                "visible_on_host": gw.visible_on_host,
                "host_surface_presented": gw.host_surface_presented,
                "input_count": gw.input_count,
                "gateway_state": resp.get("window_state", {}),
            }

    def close_window(self, window_id: str) -> Dict[str, Any]:
        """개별 창을 닫고, 열린 창이 0개가 되면 생명주기 제어기의 Idle Auto-Pause를 시작한다."""
        with self._lock:
            gw = self._require_open_window(window_id)
            try:
                self.stream_client.request({"op": "close_window", "window_id": window_id})
            finally:
                gw.state = "closed"
                gw.host_surface_presented = False
                self._windows.pop(window_id, None)
                self.lifecycle.notify_window_closed(window_id)
            return {
                "ok": True,
                "window_id": window_id,
                "runtime_id": self.runtime_id,
                "remaining_windows": len(self._windows),
                "idle_pause_armed": len(self._windows) == 0,
            }

    def list_windows(self) -> List[Dict[str, Any]]:
        with self._lock:
            return [w.to_dict() for w in self._windows.values() if w.state == "open"]


# =============================================================================
# 8. 공식 기본 슬롯 vs BYO 외부 런타임 브리지 (`ExternalGuestRuntimeBridge`)
# =============================================================================


@dataclass(frozen=True)
class RuntimeSlotRecord:
    runtime_id: str
    slot_kind: str  # "official_default" | "byo_external"
    runtime_flavor: str
    os_family: str
    qmp_endpoint: Optional[str]
    stream_endpoint: Optional[str]
    launcher_path: Optional[str]
    vgpu_backend: str
    idle_pause_seconds: float
    display_name: str
    witness_seq: Optional[int] = None
    effect_id: Optional[str] = None
    registered_at: float = field(default_factory=time.time)

    def to_dict(self) -> Dict[str, Any]:
        return {
            "runtime_id": self.runtime_id,
            "slot_kind": self.slot_kind,
            "runtime_flavor": self.runtime_flavor,
            "os_family": self.os_family,
            "qmp_endpoint": self.qmp_endpoint,
            "stream_endpoint": self.stream_endpoint,
            "launcher_path": self.launcher_path,
            "vgpu_backend": self.vgpu_backend,
            "idle_pause_seconds": self.idle_pause_seconds,
            "display_name": self.display_name,
            "witness_seq": self.witness_seq,
            "effect_id": self.effect_id,
            "registered_at": round(self.registered_at, 4),
        }


class _BoundRuntime:
    def __init__(
        self,
        record: RuntimeSlotRecord,
        lifecycle: GuestRuntimeLifecycleController,
        window_controller: Optional[HeadlessWindowStreamController],
    ) -> None:
        self.record = record
        self.lifecycle = lifecycle
        self.window_controller = window_controller


class ExternalGuestRuntimeBridge:
    """공식 기본 슬롯(`windows_exe_microvm`)과 파워유저 BYO 외부 런타임(R3 도장 + 독립 증인 CAS)을
    EULA 법적 방화벽 아래 통합 관리하는 외부 가상 런타임 브리지.
    """

    def __init__(
        self,
        *,
        state_dir: str | Path,
        host_os: Optional[str] = None,
        default_qmp_endpoint: Optional[str] = None,
        default_stream_endpoint: Optional[str] = None,
        default_idle_pause_seconds: float = DEFAULT_IDLE_PAUSE_SECONDS,
        default_vgpu_backend: Optional[str] = None,
        default_managed_pid: Optional[int] = None,
        seal_ledger_path: Optional[str | Path] = None,
        witness_db_path: Optional[str | Path] = None,
        hmac_secret: Optional[bytes] = None,
        blocked_ledger_paths: Sequence[str | Path] = (),
        blocked_keychain_paths: Sequence[str | Path] = (),
    ) -> None:
        self.state_dir = Path(state_dir).resolve()
        self.state_dir.mkdir(parents=True, exist_ok=True)
        self.host_os = normalize_host_os(host_os)

        self.eula_firewall = EulaComplianceFirewall(host_os=self.host_os)
        self.seal_db_path = Path(seal_ledger_path) if seal_ledger_path else self.state_dir / "vm_seal_ledger.db"
        self.witness_db_path = Path(witness_db_path) if witness_db_path else self.state_dir / "vm_witness.db"
        self.seal_ledger = VmBridgeSealLedger(self.seal_db_path, hmac_secret=hmac_secret)
        self.witness = IndependentVmWitness(self.witness_db_path)

        # 메인 결재 DB와 독립 증인 DB 경로까지 자동으로 NarrowChannel 차단 목록에 포함
        all_blocked_ledger = list(blocked_ledger_paths) + [self.seal_db_path, self.witness_db_path]
        self.narrow_channel = NarrowChannelGate(
            self.state_dir / "narrow_channel",
            blocked_ledger_paths=all_blocked_ledger,
            blocked_keychain_paths=blocked_keychain_paths,
        )

        self._lock = threading.RLock()
        self._runtimes: Dict[str, _BoundRuntime] = {}

        # 공식 기본 슬롯: windows_exe_microvm (KVM/WinApps 호환)
        default_vgpu = VgpuProfile.for_host(host_os=self.host_os, backend=default_vgpu_backend)
        default_record = RuntimeSlotRecord(
            runtime_id=OFFICIAL_DEFAULT_RUNTIME_ID,
            slot_kind="official_default",
            runtime_flavor="kvm_winapps",
            os_family="windows",
            qmp_endpoint=default_qmp_endpoint,
            stream_endpoint=default_stream_endpoint,
            launcher_path=None,
            vgpu_backend=default_vgpu.backend,
            idle_pause_seconds=float(default_idle_pause_seconds),
            display_name="Kordel Official Windows .exe MicroVM (KVM/WinApps Seamless)",
        )
        default_lifecycle = GuestRuntimeLifecycleController(
            OFFICIAL_DEFAULT_RUNTIME_ID,
            qmp_endpoint=default_qmp_endpoint,
            idle_pause_seconds=default_idle_pause_seconds,
            vgpu_profile=default_vgpu,
            managed_pid=default_managed_pid,
        )
        default_win_ctrl = (
            HeadlessWindowStreamController(
                OFFICIAL_DEFAULT_RUNTIME_ID,
                lifecycle=default_lifecycle,
                stream_endpoint=default_stream_endpoint,
                narrow_channel=self.narrow_channel,
            )
            if default_stream_endpoint
            else None
        )
        self._runtimes[OFFICIAL_DEFAULT_RUNTIME_ID] = _BoundRuntime(
            default_record, default_lifecycle, default_win_ctrl
        )

    def provision_guest_os_image(
        self,
        *,
        os_family: str,
        auto_download: bool = False,
        bundled_image: bool = False,
        image_url: Optional[str] = None,
        image_path: Optional[str] = None,
        host_os: Optional[str] = None,
    ) -> Dict[str, Any]:
        """게스트 OS 이미지 자동 프로비저닝 게이트.

        비(非)애플 호스트에서 macOS 이미지 자동 다운로드·번들 내장은 100% 하드 블록하며,
        실제 외부 네트워크 다운로드도 절대 수행하지 않는다.
        """
        effective_host = normalize_host_os(host_os if host_os is not None else self.host_os)
        self.eula_firewall.enforce_runtime_policy(
            os_family=os_family,
            auto_download=auto_download,
            bundled_image=bundled_image,
            provision_os=True,
            image_url=image_url,
            image_path=image_path,
            byo_user_supplied=False,
            host_os=effective_host,
            layer="runtime",
        )
        # 정책상 외부 네트워크 다운로드는 비활성(로컬 BYO 또는 사전 배치 공식 윈도우 런타임만 허용)
        if auto_download or image_url:
            raise VmBridgeRefusal(
                "VM_INVALID_REQUEST",
                "offline-only runtime bridge does not execute remote OS downloads",
            )
        return {
            "ok": True,
            "os_family": os_family,
            "host_os": effective_host,
            "mode": "local_verified_slot",
        }

    def propose_register_external_runtime(
        self,
        *,
        runtime_id: str,
        runtime_flavor: str,
        qmp_endpoint: str,
        stream_endpoint: str,
        os_family: str = "byo_user_guest",
        launcher_path: Optional[str] = None,
        display_name: Optional[str] = None,
        vgpu_backend: Optional[str] = None,
        idle_pause_seconds: float = DEFAULT_IDLE_PAUSE_SECONDS,
        auto_download: bool = False,
        bundled_image: bool = False,
        provision_os: bool = False,
        image_url: Optional[str] = None,
        image_path: Optional[str] = None,
        requested_host_mounts: Sequence[str] = (),
        byo_user_supplied: bool = True,
        host_os: Optional[str] = None,
        now: Optional[int] = None,
    ) -> RuntimeRegistrationProposal:
        """파워유저가 직접 설치한 외부 런타임(WinApps/KVM/WSM/UTM 등) 연결을 위한 R3 도장 결재 카드를 생성한다."""
        effective_host = normalize_host_os(host_os if host_os is not None else self.host_os)

        # 1단계: 스키마/법적 EULA 방화벽 검증 (결재 카드 생성 전에 차단!)
        self.eula_firewall.validate_schema_payload(
            {
                "os_family": os_family,
                "auto_download": auto_download,
                "bundled_image": bundled_image,
                "provision_os": provision_os,
                "image_url": image_url,
                "image_path": image_path,
                "launcher_path": launcher_path,
                "byo_user_supplied": byo_user_supplied,
            },
            host_os=effective_host,
        )

        # 2단계: 식별자·로컬 엔드포인트·vGPU·호스트 마운트 금지 검증
        rid = _validate_identifier(runtime_id, "runtime_id")
        if rid == OFFICIAL_DEFAULT_RUNTIME_ID:
            raise VmBridgeRefusal(
                "VM_INVALID_REQUEST",
                f"cannot overwrite official default slot {OFFICIAL_DEFAULT_RUNTIME_ID!r}",
            )
        if runtime_flavor not in ALLOWED_RUNTIME_FLAVORS:
            raise VmBridgeRefusal(
                "VM_INVALID_REQUEST",
                f"unsupported runtime_flavor={runtime_flavor!r}; allowed={sorted(ALLOWED_RUNTIME_FLAVORS)}",
            )
        parse_local_endpoint(qmp_endpoint)
        parse_local_endpoint(stream_endpoint)
        for mpath in requested_host_mounts:
            self.narrow_channel.assert_mount_allowed(mpath)

        vgpu = VgpuProfile.for_host(host_os=effective_host, backend=vgpu_backend)
        if idle_pause_seconds <= 0:
            raise VmBridgeRefusal("VM_INVALID_REQUEST", "idle_pause_seconds must be > 0")

        label = (display_name or f"BYO External Runtime ({runtime_flavor}:{rid})").strip()
        slot_key = f"{DEFAULT_REGISTER_VERB}:{rid}"
        spec: Dict[str, Any] = {
            "runtime_id": rid,
            "slot_kind": "byo_external",
            "runtime_flavor": runtime_flavor,
            "os_family": os_family,
            "qmp_endpoint": qmp_endpoint,
            "stream_endpoint": stream_endpoint,
            "launcher_path": launcher_path,
            "display_name": label,
            "vgpu_backend": vgpu.backend,
            "idle_pause_seconds": float(idle_pause_seconds),
            "byo_user_supplied": bool(byo_user_supplied),
            "auto_download": False,
            "bundled_image": False,
            "host_os": effective_host,
        }
        face = (
            f"[R3 외부 가상 런타임 연결 결재]\n"
            f"- 슬롯 ID: {rid} ({runtime_flavor})\n"
            f"- 표시 이름: {label}\n"
            f"- 게스트 OS(BYO 사용자 설치본): {os_family}\n"
            f"- QMP 제어 소켓: {qmp_endpoint}\n"
            f"- 창 스트림 소켓: {stream_endpoint}\n"
            f"- vGPU / 유휴 동면: {vgpu.backend} / {idle_pause_seconds}s\n"
            f"- 호스트 드라이브 마운트: 금지 (NarrowChannel inbox/outbox 단일 파일만 허용)"
        )

        return self.seal_ledger.create_proposal(
            runtime_id=rid,
            slot_key=slot_key,
            spec=spec,
            face=face,
            verb=DEFAULT_REGISTER_VERB,
            now=now,
        )

    def approve_registration_with_seal(
        self,
        effect_id: str,
        *,
        seen_face: str,
        voice: str = "seal",
        now: Optional[int] = None,
    ) -> SealToken:
        return self.seal_ledger.approve_with_seal(
            effect_id,
            seen_face=seen_face,
            voice=voice,
            now=now,
        )

    def register_external_runtime(
        self,
        effect_id: str,
        seal_proof: str,
        *,
        now: Optional[int] = None,
    ) -> RuntimeSlotRecord:
        """R3 도장 소비 + 독립 증인 SQLite CAS 선점 후 BYO 외부 런타임 슬롯을 연결한다."""
        # 1) R3 도장 1회성 검증 및 원자 소비
        authorized = self.seal_ledger.authorize_and_consume(
            effect_id,
            seal_proof,
            expected_verb=DEFAULT_REGISTER_VERB,
            now=now,
        )
        spec = authorized["spec"]
        rid = str(authorized["runtime_id"])
        slot_key = str(authorized["slot_key"])
        digest = str(authorized["digest"])

        # 2) 런타임 계층 EULA 방화벽 이중 검증 (Defense-in-Depth)
        self.eula_firewall.enforce_runtime_policy(
            os_family=spec.get("os_family"),
            auto_download=bool(spec.get("auto_download", False)),
            bundled_image=bool(spec.get("bundled_image", False)),
            provision_os=bool(spec.get("provision_os", False)),
            image_url=spec.get("image_url"),
            image_path=spec.get("image_path"),
            provision_command=spec.get("launcher_path"),
            byo_user_supplied=bool(spec.get("byo_user_supplied", False)),
            host_os=spec.get("host_os") or self.host_os,
            layer="runtime",
        )

        # 3) 물리 분리 독립 증인 SQLite CAS 선점 (스레드 경합·장부 되감기 중복 0건 보장)
        claim = self.witness.reserve_before_register(slot_key, effect_id, digest)
        if not claim.granted:
            raise VmBridgeRefusal(
                "VM_WITNESS_DUPLICATE",
                f"independent witness rejected duplicate BYO runtime registration: {claim.reason}",
                extra={"slot_key": slot_key, "existing_seq": claim.seq, "existing_effect": claim.effect_id},
            )

        try:
            vgpu = VgpuProfile.for_host(
                host_os=spec.get("host_os") or self.host_os,
                backend=spec.get("vgpu_backend"),
            )
            record = RuntimeSlotRecord(
                runtime_id=rid,
                slot_kind="byo_external",
                runtime_flavor=str(spec["runtime_flavor"]),
                os_family=str(spec["os_family"]),
                qmp_endpoint=str(spec["qmp_endpoint"]),
                stream_endpoint=str(spec["stream_endpoint"]),
                launcher_path=spec.get("launcher_path"),
                vgpu_backend=vgpu.backend,
                idle_pause_seconds=float(spec["idle_pause_seconds"]),
                display_name=str(spec["display_name"]),
                witness_seq=claim.seq,
                effect_id=effect_id,
            )
            lifecycle = GuestRuntimeLifecycleController(
                rid,
                qmp_endpoint=record.qmp_endpoint,
                idle_pause_seconds=record.idle_pause_seconds,
                vgpu_profile=vgpu,
            )
            win_ctrl = HeadlessWindowStreamController(
                rid,
                lifecycle=lifecycle,
                stream_endpoint=str(record.stream_endpoint),
                narrow_channel=self.narrow_channel,
            )
            with self._lock:
                self._runtimes[rid] = _BoundRuntime(record, lifecycle, win_ctrl)
            self.witness.mark_outcome(slot_key, effect_id, "confirmed")
            return record
        except Exception:
            self.witness.mark_outcome(slot_key, effect_id, "failed")
            raise

    def get_runtime(self, runtime_id: str = OFFICIAL_DEFAULT_RUNTIME_ID) -> _BoundRuntime:
        with self._lock:
            rt = self._runtimes.get(runtime_id)
            if rt is None:
                raise VmBridgeRefusal("VM_RUNTIME_NOT_FOUND", f"runtime slot not found: {runtime_id}")
            return rt

    def list_runtimes(self) -> List[Dict[str, Any]]:
        with self._lock:
            out: List[Dict[str, Any]] = []
            for rt in self._runtimes.values():
                item = rt.record.to_dict()
                item["lifecycle"] = rt.lifecycle.status()
                item["open_windows"] = rt.window_controller.list_windows() if rt.window_controller else []
                out.append(item)
            return out

    def close(self) -> None:
        with self._lock:
            for rt in self._runtimes.values():
                rt.lifecycle.close()


# =============================================================================
# 9. MCP 도구 정의 (`KORDEL_VM_BRIDGE_TOOL_DEFINITION`) & 통합 파사드 (`KordelGuestRuntimeBridge`)
# =============================================================================


KORDEL_VM_BRIDGE_TOOL_DEFINITION: Dict[str, Any] = {
    "name": "kordel_vm_bridge",
    "description": (
        "Kordel 게스트 가상 런타임 브리지: 창 단위 투명/AI 헤드리스 스트리밍, "
        "WSM식 Idle Auto-Pause 자동 동면/즉시 깨우기, NarrowChannel 단일 파일 스테이징, "
        "EULA 준수 BYO 외부 런타임(R3 도장) 등록 제안을 수행합니다."
    ),
    "inputSchema": {
        "type": "object",
        "additionalProperties": False,
        "required": ["action"],
        "properties": {
            "action": {
                "type": "string",
                "enum": [
                    "status",
                    "open_window",
                    "capture_window",
                    "send_input",
                    "close_window",
                    "stage_file",
                    "propose_register_runtime",
                ],
                "description": "수행할 VM 브리지 동작",
            },
            "runtime_id": {
                "type": "string",
                "description": "대상 런타임 슬롯 ID (기본: windows_exe_microvm)",
            },
            "window_id": {
                "type": "string",
                "description": "개별 게스트 창 식별자",
            },
            "app_id": {
                "type": "string",
                "description": "창을 열 게스트 앱 ID",
            },
            "title": {
                "type": "string",
                "description": "개별 창 제목",
            },
            "width": {
                "type": "integer",
                "minimum": 64,
                "maximum": 7680,
                "description": "창 너비(px)",
            },
            "height": {
                "type": "integer",
                "minimum": 64,
                "maximum": 4320,
                "description": "창 높이(px)",
            },
            "visible_on_host": {
                "type": "boolean",
                "description": "True=사용자 화면 투명 미니 창, False=AI 전용 헤드리스 백그라운드 창",
            },
            "input_action": {
                "type": "string",
                "enum": sorted(ALLOWED_INPUT_ACTIONS),
                "description": "send_input 동작 종류(click/type_text/key_press 등)",
            },
            "x": {
                "type": "integer",
                "minimum": 0,
                "description": "창 내부 클릭 X 좌표",
            },
            "y": {
                "type": "integer",
                "minimum": 0,
                "description": "창 내부 클릭 Y 좌표",
            },
            "text": {
                "type": "string",
                "description": "type_text 입력 문자열(UTF-8 한글 지원)",
            },
            "key": {
                "type": "string",
                "description": "key_press 키 심볼(예: Enter, Tab, Escape)",
            },
            "src_path": {
                "type": "string",
                "description": "stage_file로 게스트 inbox에 사본 전달할 단일 호스트 파일 경로",
            },
            "target_name": {
                "type": "string",
                "description": "게스트 inbox 내 저장 파일명(선택)",
            },
            "runtime_flavor": {
                "type": "string",
                "enum": sorted(ALLOWED_RUNTIME_FLAVORS),
                "description": "BYO 외부 런타임 종류(kvm_winapps/wsm/utm/qemu_kvm/custom_byo)",
            },
            "os_family": {
                "type": "string",
                "description": "게스트 OS 계열(비애플 호스트에서 macOS 자동 프로비저닝은 법적 금지)",
            },
            "qmp_endpoint": {
                "type": "string",
                "description": "로컬 QMP 제어 소켓(unix:// 또는 tcp://127.0.0.1:<port>)",
            },
            "stream_endpoint": {
                "type": "string",
                "description": "로컬 창 스트림 게이트웨이 소켓(unix:// 또는 tcp://127.0.0.1:<port>)",
            },
            "launcher_path": {
                "type": "string",
                "description": "BYO 외부 런타임 로컬 런처 경로(선택)",
            },
            "display_name": {
                "type": "string",
                "description": "BYO 외부 런타임 표시 이름",
            },
            "vgpu_backend": {
                "type": "string",
                "enum": sorted(ALLOWED_VGPU_BACKENDS),
                "description": "vGPU 백엔드(virtio_vulkan 또는 metal_host)",
            },
            "idle_pause_seconds": {
                "type": "number",
                "exclusiveMinimum": 0,
                "description": "유휴 자동 동면 대기 시간(초, 기본 60)",
            },
            "auto_download": {
                "type": "boolean",
                "description": "OS 자동 다운로드 요청 여부(비애플 macOS 요청 시 하드 블록)",
            },
            "bundled_image": {
                "type": "boolean",
                "description": "OS 이미지 번들 내장 요청 여부(비애플 macOS 요청 시 하드 블록)",
            },
            "image_url": {
                "type": "string",
                "description": "OS 이미지 URL(비애플 macOS/Apple 복구 URL 하드 블록)",
            },
            "image_path": {
                "type": "string",
                "description": "OS 이미지 파일 경로(비애플 .ipsw/BaseSystem.dmg 하드 블록)",
            },
            "byo_user_supplied": {
                "type": "boolean",
                "description": "사용자가 직접 설치한 외부 런타임 여부",
            },
            "include_base64": {
                "type": "boolean",
                "description": "capture_window 응답에 PNG base64 포함 여부",
            },
        },
    },
}


class KordelGuestRuntimeBridge:
    """코델 게스트 가상 런타임 브리지 통합 파사드.

    생명주기(Idle Auto-Pause/QMP/vGPU), 개별 창 스트리밍(투명/AI 헤드리스),
    NarrowChannelGate, Apple EULA 법적 방화벽, BYO 외부 런타임 R3 도장·독립 증인 CAS,
    Tier 3 `winapps_seamless.json` 연동 및 MCP 디스패처를 하나의 안전한 인터페이스로 제공한다.
    """

    def __init__(
        self,
        *,
        state_dir: str | Path,
        host_os: Optional[str] = None,
        default_qmp_endpoint: Optional[str] = None,
        default_stream_endpoint: Optional[str] = None,
        default_idle_pause_seconds: float = DEFAULT_IDLE_PAUSE_SECONDS,
        default_vgpu_backend: Optional[str] = None,
        default_managed_pid: Optional[int] = None,
        seal_ledger_path: Optional[str | Path] = None,
        witness_db_path: Optional[str | Path] = None,
        hmac_secret: Optional[bytes] = None,
        blocked_ledger_paths: Sequence[str | Path] = (),
        blocked_keychain_paths: Sequence[str | Path] = (),
    ) -> None:
        self.external_bridge = ExternalGuestRuntimeBridge(
            state_dir=state_dir,
            host_os=host_os,
            default_qmp_endpoint=default_qmp_endpoint,
            default_stream_endpoint=default_stream_endpoint,
            default_idle_pause_seconds=default_idle_pause_seconds,
            default_vgpu_backend=default_vgpu_backend,
            default_managed_pid=default_managed_pid,
            seal_ledger_path=seal_ledger_path,
            witness_db_path=witness_db_path,
            hmac_secret=hmac_secret,
            blocked_ledger_paths=blocked_ledger_paths,
            blocked_keychain_paths=blocked_keychain_paths,
        )
        self._window_to_runtime: Dict[str, str] = {}
        self._lock = threading.RLock()

    @property
    def eula_firewall(self) -> EulaComplianceFirewall:
        return self.external_bridge.eula_firewall

    @property
    def narrow_channel(self) -> NarrowChannelGate:
        return self.external_bridge.narrow_channel

    @property
    def seal_ledger(self) -> VmBridgeSealLedger:
        return self.external_bridge.seal_ledger

    @property
    def witness(self) -> IndependentVmWitness:
        return self.external_bridge.witness

    def get_lifecycle(self, runtime_id: str = OFFICIAL_DEFAULT_RUNTIME_ID) -> GuestRuntimeLifecycleController:
        return self.external_bridge.get_runtime(runtime_id).lifecycle

    def get_window_controller(
        self, runtime_id: str = OFFICIAL_DEFAULT_RUNTIME_ID
    ) -> HeadlessWindowStreamController:
        rt = self.external_bridge.get_runtime(runtime_id)
        if rt.window_controller is None:
            raise VmBridgeRefusal(
                "VM_RUNTIME_STATE_INVALID",
                f"runtime {runtime_id!r} has no window stream endpoint configured",
            )
        return rt.window_controller

    def configure_tier3_manifest(
        self,
        manifest_path: str | Path,
        *,
        runtime_id: str = OFFICIAL_DEFAULT_RUNTIME_ID,
        vgpu_backend: Optional[str] = None,
    ) -> Tier3RuntimeStagingConfig:
        lifecycle = self.get_lifecycle(runtime_id)
        return lifecycle.configure_from_tier3_manifest(
            manifest_path,
            staging_base_dir=self.external_bridge.state_dir,
            host_os=self.external_bridge.host_os,
            vgpu_backend=vgpu_backend,
        )

    def open_window(
        self,
        *,
        app_id: str,
        title: str,
        width: int = 800,
        height: int = 600,
        visible_on_host: bool = True,
        runtime_id: str = OFFICIAL_DEFAULT_RUNTIME_ID,
        window_id: Optional[str] = None,
    ) -> GuestWindow:
        ctrl = self.get_window_controller(runtime_id)
        gw = ctrl.open_window(
            app_id=app_id,
            title=title,
            width=width,
            height=height,
            visible_on_host=visible_on_host,
            window_id=window_id,
        )
        with self._lock:
            self._window_to_runtime[gw.window_id] = runtime_id
        return gw

    def _resolve_window_controller(
        self, window_id: str, runtime_id: Optional[str] = None
    ) -> HeadlessWindowStreamController:
        with self._lock:
            rid = runtime_id or self._window_to_runtime.get(window_id)
        if not rid:
            raise VmBridgeRefusal("VM_WINDOW_NOT_FOUND", f"unknown window_id: {window_id}")
        return self.get_window_controller(rid)

    def capture_window_frame(
        self, window_id: str, *, runtime_id: Optional[str] = None
    ) -> WindowFrameCapture:
        return self._resolve_window_controller(window_id, runtime_id).capture_window_frame(window_id)

    def send_window_input(
        self,
        window_id: str,
        action: str,
        x: Optional[int] = None,
        y: Optional[int] = None,
        text: Optional[str] = None,
        key: Optional[str] = None,
        *,
        runtime_id: Optional[str] = None,
    ) -> Dict[str, Any]:
        return self._resolve_window_controller(window_id, runtime_id).send_window_input(
            window_id, action, x=x, y=y, text=text, key=key
        )

    def close_window(self, window_id: str, *, runtime_id: Optional[str] = None) -> Dict[str, Any]:
        ctrl = self._resolve_window_controller(window_id, runtime_id)
        res = ctrl.close_window(window_id)
        with self._lock:
            self._window_to_runtime.pop(window_id, None)
        return res

    def stage_file_to_guest(
        self, window_id: str, src_path: str | Path, *, target_name: Optional[str] = None
    ) -> StagedFileRecord:
        return self.narrow_channel.stage_file_to_guest(window_id, src_path, target_name=target_name)

    def collect_file_from_guest(
        self, window_id: str, filename: str, dest_path: str | Path
    ) -> StagedFileRecord:
        return self.narrow_channel.collect_file_from_guest(window_id, filename, dest_path)

    def propose_register_external_runtime(self, **kwargs: Any) -> RuntimeRegistrationProposal:
        return self.external_bridge.propose_register_external_runtime(**kwargs)

    def approve_registration_with_seal(
        self, effect_id: str, *, seen_face: str, voice: str = "seal", now: Optional[int] = None
    ) -> SealToken:
        return self.external_bridge.approve_registration_with_seal(
            effect_id, seen_face=seen_face, voice=voice, now=now
        )

    def register_external_runtime(
        self, effect_id: str, seal_proof: str, *, now: Optional[int] = None
    ) -> RuntimeSlotRecord:
        return self.external_bridge.register_external_runtime(effect_id, seal_proof, now=now)

    def status(self, runtime_id: Optional[str] = None) -> Dict[str, Any]:
        if runtime_id:
            rt = self.external_bridge.get_runtime(runtime_id)
            return {
                "ok": True,
                "host_os": self.external_bridge.host_os,
                "runtime": {
                    **rt.record.to_dict(),
                    "lifecycle": rt.lifecycle.status(),
                    "open_windows": rt.window_controller.list_windows() if rt.window_controller else [],
                },
            }
        return {
            "ok": True,
            "host_os": self.external_bridge.host_os,
            "official_default_runtime": OFFICIAL_DEFAULT_RUNTIME_ID,
            "runtimes": self.external_bridge.list_runtimes(),
            "witness_claim_count": self.witness.count_claims(),
        }

    def handle_mcp_call(self, arguments: Dict[str, Any]) -> Dict[str, Any]:
        """`KORDEL_VM_BRIDGE_TOOL_DEFINITION` 규격에 따른 엄격한 MCP 디스패처."""
        if not isinstance(arguments, dict):
            raise VmBridgeRefusal("VM_INVALID_REQUEST", "MCP arguments must be a JSON object")

        # 스키마 레벨 EULA 선차단 (unknown key 검사 전이라도 불법 macOS 프로비저닝은 법적 차단)
        self.eula_firewall.validate_schema_payload(arguments)

        allowed_keys = set(KORDEL_VM_BRIDGE_TOOL_DEFINITION["inputSchema"]["properties"].keys())
        extra_keys = set(arguments.keys()) - allowed_keys
        if extra_keys:
            raise VmBridgeRefusal(
                "VM_INVALID_REQUEST",
                f"unexpected MCP argument keys: {sorted(extra_keys)}",
            )

        action = arguments.get("action")
        if action not in ALLOWED_MCP_ACTIONS:
            raise VmBridgeRefusal(
                "VM_INVALID_REQUEST",
                f"invalid MCP action={action!r}; allowed={sorted(ALLOWED_MCP_ACTIONS)}",
            )

        runtime_id = str(arguments.get("runtime_id") or OFFICIAL_DEFAULT_RUNTIME_ID)

        if action == "status":
            return self.status(runtime_id=arguments.get("runtime_id"))

        if action == "open_window":
            app_id = arguments.get("app_id")
            title = arguments.get("title") or str(app_id or "Guest Window")
            if not app_id:
                raise VmBridgeRefusal("VM_INVALID_REQUEST", "open_window requires app_id")
            gw = self.open_window(
                app_id=str(app_id),
                title=str(title),
                width=int(arguments.get("width", 800)),
                height=int(arguments.get("height", 600)),
                visible_on_host=bool(arguments.get("visible_on_host", True)),
                runtime_id=runtime_id,
                window_id=arguments.get("window_id"),
            )
            return {"ok": True, "window": gw.to_dict()}

        if action == "capture_window":
            wid = arguments.get("window_id")
            if not wid:
                raise VmBridgeRefusal("VM_INVALID_REQUEST", "capture_window requires window_id")
            cap = self.capture_window_frame(str(wid), runtime_id=arguments.get("runtime_id"))
            return {
                "ok": True,
                "frame": cap.to_summary_dict(include_base64=bool(arguments.get("include_base64", False))),
            }

        if action == "send_input":
            wid = arguments.get("window_id")
            inp = arguments.get("input_action")
            if not wid or not inp:
                raise VmBridgeRefusal("VM_INVALID_REQUEST", "send_input requires window_id and input_action")
            return self.send_window_input(
                str(wid),
                str(inp),
                x=arguments.get("x"),
                y=arguments.get("y"),
                text=arguments.get("text"),
                key=arguments.get("key"),
                runtime_id=arguments.get("runtime_id"),
            )

        if action == "close_window":
            wid = arguments.get("window_id")
            if not wid:
                raise VmBridgeRefusal("VM_INVALID_REQUEST", "close_window requires window_id")
            return self.close_window(str(wid), runtime_id=arguments.get("runtime_id"))

        if action == "stage_file":
            wid = arguments.get("window_id")
            src = arguments.get("src_path")
            if not wid or not src:
                raise VmBridgeRefusal("VM_INVALID_REQUEST", "stage_file requires window_id and src_path")
            rec = self.stage_file_to_guest(str(wid), str(src), target_name=arguments.get("target_name"))
            return {"ok": True, "staged": rec.to_dict()}

        if action == "propose_register_runtime":
            rid = arguments.get("runtime_id")
            flavor = arguments.get("runtime_flavor")
            qmp_ep = arguments.get("qmp_endpoint")
            stream_ep = arguments.get("stream_endpoint")
            if not rid or not flavor or not qmp_ep or not stream_ep:
                raise VmBridgeRefusal(
                    "VM_INVALID_REQUEST",
                    "propose_register_runtime requires runtime_id, runtime_flavor, qmp_endpoint, stream_endpoint",
                )
            prop = self.propose_register_external_runtime(
                runtime_id=str(rid),
                runtime_flavor=str(flavor),
                qmp_endpoint=str(qmp_ep),
                stream_endpoint=str(stream_ep),
                os_family=str(arguments.get("os_family") or "byo_user_guest"),
                launcher_path=arguments.get("launcher_path"),
                display_name=arguments.get("display_name"),
                vgpu_backend=arguments.get("vgpu_backend"),
                idle_pause_seconds=float(arguments.get("idle_pause_seconds", DEFAULT_IDLE_PAUSE_SECONDS)),
                auto_download=bool(arguments.get("auto_download", False)),
                bundled_image=bool(arguments.get("bundled_image", False)),
                image_url=arguments.get("image_url"),
                image_path=arguments.get("image_path"),
                byo_user_supplied=bool(arguments.get("byo_user_supplied", True)),
            )
            return {"ok": True, "proposal": prop.to_dict()}

        raise VmBridgeRefusal("VM_INVALID_REQUEST", f"unhandled action: {action}")

    def close(self) -> None:
        self.external_bridge.close()

    def __enter__(self) -> "KordelGuestRuntimeBridge":
        return self

    def __exit__(self, _exc_type: Any, _exc: Any, _tb: Any) -> None:
        self.close()


__all__ = [
    "ALLOWED_INPUT_ACTIONS",
    "ALLOWED_MCP_ACTIONS",
    "ALLOWED_RUNTIME_FLAVORS",
    "ALLOWED_RUNTIME_STATES",
    "ALLOWED_VGPU_BACKENDS",
    "DEFAULT_IDLE_PAUSE_SECONDS",
    "DEFAULT_REGISTER_VERB",
    "DEFAULT_SEAL_TTL_SECONDS",
    "EulaComplianceFirewall",
    "ExternalGuestRuntimeBridge",
    "GuestRuntimeLifecycleController",
    "GuestWindow",
    "HeadlessWindowStreamController",
    "IndependentVmWitness",
    "JOB_FIELDS",
    "KORDEL_VM_BRIDGE_TOOL_DEFINITION",
    "KordelGuestRuntimeBridge",
    "NarrowChannelGate",
    "OFFICIAL_DEFAULT_RUNTIME_ID",
    "PNG_SIGNATURE",
    "QmpClient",
    "RuntimeRegistrationProposal",
    "RuntimeSlotRecord",
    "SealToken",
    "StagedFileRecord",
    "Tier3RuntimeStagingConfig",
    "VM_BRIDGE_ERROR_CATALOG",
    "VgpuProfile",
    "VmBridgeRefusal",
    "VmBridgeSealLedger",
    "WindowFrameCapture",
    "WindowStreamClient",
    "WitnessClaimResult",
    "compute_job_17_digest",
    "connect_local_endpoint",
    "encode_rgb_png",
    "load_tier3_winapps_manifest",
    "normalize_host_os",
    "parse_local_endpoint",
    "validate_png_bytes",
]
