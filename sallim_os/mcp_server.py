"""표준 MCP 22-시스템콜 서버 (JSON-RPC 2.0 over stdio, Stage 2).

코어 12개 시스템콜 (전면 고도화):
  1. sallim_wake           2. sallim_take (5KB 이내 압축)
  3. sallim_find (match 정직 보고)  4. sallim_open (total/next_cursor)
  5. sallim_claim (원문 검증·서버 등급) 6. sallim_fix (원본 사실 보호)
  7. sallim_op_propose (신규 AI 아티팩트 자동 생성 + 주인 보호)
  8. sallim_publish (서버 직접 렌더링 검증)
  9. sallim_effect_propose  10. sallim_ask (중복 방지 + 답변 연계)
 11. sallim_note (본문 영구 저장) 12. sallim_finish (run_id 영수증 + wake v2)

AI 생산성 · M2 · M4 · 자율 브라우저 확장 10개 시스템콜:
 13. sallim_docs          14. sallim_read
 15. sallim_open_batch    16. sallim_table
 17. sallim_match         18. sallim_reindex
 19. sallim_look (PDF/이미지 시각 확인)
 20. sallim_scout_web (M2) 21. sallim_export_doc (M4)
 22. sallim_browse (자율 인터랙티브 웹 브라우저 조작·스크린샷 보고)

임의 셸 실행, 임의 경로 쓰기, 무제한 외부 URL fetch 도구는 여전히 0개다.
"""

from __future__ import annotations

import base64
import json
import os
import re
import subprocess
import sys
import tempfile
from pathlib import Path
from typing import Any

from .browser import run_browse_web
from .desktop_gui import (
    KORDEL_APP_CONTROL_TOOL_DEFINITION,
    DesktopGUIController,
    kordel_app_control,
)
from .errors import DomainRefusal, classify_exception, validate_tool_args
from .exe_repackager import (
    KORDEL_INSTALL_APP_TOOL_DEFINITION,
    KordelExeRepackager,
)
from .exporter import export_document
from .ingest import ingest_path, is_source_changed
from .ledger import Ledger, now_iso
from .lounge import KORDEL_MEDIA_LOUNGE_TOOL_DEFINITION, KordelMediaLounge
from .messenger_hub import KORDEL_MESSENGER_HUB_TOOL_DEFINITION, KordelMessengerHub
from .match import match_table_column_against_docs, resolve_table
from .native import native_pdf_render
from .parsers.common import q_match
from .scout import run_scout_web
from .search import build_doc_handles, normalize_nfc, resolve_doc_filter, resolve_single_doc, search_blocks
from .vm_bridge import (
    KORDEL_VM_BRIDGE_TOOL_DEFINITION,
    KordelGuestRuntimeBridge,
)
from .voice_call import (
    KORDEL_VOICE_CALL_TOOL_DEFINITION,
    CallBrief,
    VoiceCallChannel,
    VoiceCallLedgerStore,
    IndependentVoiceWitness,
    validate_call_request_schema,
)
from .voice_messenger import (
    KORDEL_VOICE_MESSENGER_TOOL_DEFINITION,
    KordelVoiceMessengerRelay,
)
from .workshop import (
    KORDEL_CODING_WORKSHOP_TOOL_DEFINITION,
    KordelCodingWorkshop,
)


def _resize_image_for_mcp(img_path: Path, max_dim: int = 1200) -> tuple[bytes, str, int, int]:
    """이미지를 긴 변 max_dim px 이하(약 150~400KB)로 리사이즈해 MCP image content용 (bytes, mime, w, h)로 반환한다."""
    def _dims(p: Path) -> tuple[int, int]:
        w, h = 0, 0
        try:
            info = subprocess.run(
                ["/usr/bin/sips", "-g", "pixelWidth", "-g", "pixelHeight", str(p)],
                capture_output=True,
                text=True,
                timeout=10,
                check=False,
            )
            for line in (info.stdout or "").splitlines():
                if "pixelWidth:" in line:
                    w = int(line.split(":", 1)[1].strip())
                elif "pixelHeight:" in line:
                    h = int(line.split(":", 1)[1].strip())
        except Exception:
            pass
        return w, h

    orig_w, orig_h = _dims(img_path)
    need_resize = max(orig_w, orig_h) > max_dim

    with tempfile.TemporaryDirectory(prefix="sallim-look-resize-") as tmpdir:
        tmp = Path(tmpdir)
        out_png = tmp / "resized.png"
        cmd_png = ["/usr/bin/sips"]
        if need_resize:
            cmd_png += ["-Z", str(max_dim)]
        cmd_png += ["-s", "format", "png", str(img_path), "--out", str(out_png)]
        subprocess.run(cmd_png, capture_output=True, timeout=15, check=False)

        if not out_png.exists() or out_png.stat().st_size == 0:
            raw = img_path.read_bytes()
            ext = img_path.suffix.lower()
            mime = "image/jpeg" if ext in (".jpg", ".jpeg") else "image/png"
            return raw, mime, orig_w, orig_h

        w, h = _dims(out_png)
        png_bytes = out_png.read_bytes()
        if len(png_bytes) <= 420_000:
            return png_bytes, "image/png", w, h

        out_jpg = tmp / "resized.jpg"
        cmd_jpg = ["/usr/bin/sips"]
        if need_resize:
            cmd_jpg += ["-Z", str(max_dim)]
        cmd_jpg += ["-s", "format", "jpeg", "-s", "formatOptions", "82", str(img_path), "--out", str(out_jpg)]
        subprocess.run(cmd_jpg, capture_output=True, timeout=15, check=False)
        if out_jpg.exists() and out_jpg.stat().st_size > 0:
            jw, jh = _dims(out_jpg)
            return out_jpg.read_bytes(), "image/jpeg", jw or w, jh or h
        return png_bytes, "image/png", w, h

SUPPORTED_PROTOCOL_VERSIONS = ("2024-11-05", "2025-03-26", "2025-06-18", "2025-11-25")
DEFAULT_PROTOCOL_VERSION = "2024-11-05"

CORE_TOOL_NAMES = (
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
)

EXTENDED_TOOL_NAMES = (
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
)

PHASE3_TOOL_NAMES = (
    "kordel_app_control",
    "kordel_voice_call",
    "kordel_install_app",
    "kordel_coding_workshop",
    "kordel_vm_bridge",
    "kordel_voice_messenger",
    "kordel_roundtable",
    "kordel_media_lounge",
    "kordel_messenger_hub",
)

KORDEL_ROUNDTABLE_TOOL_DEFINITION: dict[str, Any] = {
    "name": "kordel_roundtable",
    "description": "Claude·GPT·Gemini·Grok 구독 두뇌들이 1라운드 병렬 발제 → 2라운드 교차 비평 → 3라운드 의장 합의 종합을 수행한다. 비밀 서랍(hush=1) 건에서는 원격 모델을 호출하지 않고 로컬 전용으로만 정리한다.",
    "inputSchema": {
        "type": "object",
        "properties": {
            "matter_id": {"type": "string"},
            "prompt": {"type": "string"},
            "participants": {
                "type": "array",
                "items": {"type": "string", "enum": ["claude", "gpt", "gemini", "grok"]},
            },
            "chair": {"type": "string", "enum": ["claude", "gpt", "gemini", "grok"]},
            "timeout_sec": {"type": "integer", "minimum": 5, "maximum": 180},
        },
        "required": ["matter_id", "prompt"],
    },
}

TOOL_DEFINITIONS: list[dict[str, Any]] = [
    # ── 코어 12종 ─────────────────────────────────────────────────────────
    {
        "name": "sallim_wake",
        "description": "현재 열린 건(matter) 목록(문서 수·열린 질문 수 포함)과 지정 건의 인수인계표(wake v2)를 읽는다. 잠긴 서랍은 보이지 않는다.",
        "inputSchema": {
            "type": "object",
            "additionalProperties": False,
            "properties": {
                "matter_id": {"type": "string", "minLength": 1, "description": "선택. 특정 건 ID의 인수인계표를 읽음"},
            },
        },
    },
    {
        "name": "sallim_take",
        "description": "특정 건의 압축 요약(문서 목록, 사실 개수 및 핵심 바인딩 사실, 아티팩트/발행화면, 대기/답변 질문, 메모, 사용 가능한 연락처·봉투, 직전 wake)을 5KB 이내로 가져온다.",
        "inputSchema": {
            "type": "object",
            "additionalProperties": False,
            "properties": {
                "matter_id": {"type": "string", "minLength": 1},
                "max_docs": {"type": "integer", "minimum": 1, "maximum": 50},
                "include": {
                    "type": "array",
                    "items": {"type": "string", "enum": ["public_evidence", "views", "notes", "effects"]},
                },
            },
            "required": ["matter_id"],
        },
    },
    {
        "name": "sallim_find",
        "description": "한국어 NFC 2-gram FTS5로 색인된 문서에서 검색어를 찾는다. match(exact|all_words|partial|none)를 정직하게 보고한다.",
        "inputSchema": {
            "type": "object",
            "additionalProperties": False,
            "properties": {
                "query": {"type": "string", "minLength": 1},
                "matter_id": {"type": "string", "minLength": 1},
                "docs": {
                    "oneOf": [
                        {"type": "string", "minLength": 1},
                        {"type": "array", "minItems": 1, "items": {"type": "string", "minLength": 1}},
                    ]
                },
                "kinds": {
                    "type": "array",
                    "minItems": 1,
                    "items": {"type": "string", "enum": ["para", "table", "row", "head", "box", "note", "endnote", "aside"]},
                },
                "limit": {"type": "integer", "minimum": 1, "maximum": 50},
                "context": {"type": "integer", "minimum": 0, "maximum": 5},
                "max_chars": {"type": "integer", "minimum": 50, "maximum": 2000},
            },
            "required": ["query"],
        },
    },
    {
        "name": "sallim_open",
        "description": "색인된 블록 ID 또는 blob ID의 원문과 출처 자리표(anchor)·SHA-256·원본 변경 여부(source_changed)를 연다. 잘렸으면 total과 next_cursor를 준다.",
        "inputSchema": {
            "type": "object",
            "additionalProperties": False,
            "properties": {
                "block_id": {"type": "integer", "minimum": 1},
                "blob_id": {"type": "string", "minLength": 1},
                "start": {"type": "integer", "minimum": 0},
                "limit": {"type": "integer", "minimum": 1, "maximum": 100},
            },
        },
    },
    {
        "name": "sallim_claim",
        "description": "원본 근거(source_blob_id + anchor)를 검증해 새 사실(fact)을 장부에 등록한다. 신뢰 등급은 서버가 부여한다.",
        "inputSchema": {
            "type": "object",
            "additionalProperties": False,
            "properties": {
                "matter_id": {"type": "string", "minLength": 1},
                "key": {"type": "string", "minLength": 1},
                "value": {"type": "string", "minLength": 1},
                "anchor": {"type": "string", "minLength": 1},
                "source_blob_id": {"type": "string", "minLength": 1},
                "grade": {"type": "integer", "minimum": 0, "maximum": 4},
            },
            "required": ["matter_id", "key", "value", "anchor"],
        },
    },
    {
        "name": "sallim_fix",
        "description": "AI가 등록한 사실(등급 0~2)의 값을 정정한다. 원본 추출/주인 확정 사실(등급 3~4)은 임의 변조가 차단된다.",
        "inputSchema": {
            "type": "object",
            "additionalProperties": False,
            "properties": {
                "fact_id": {"type": "string", "minLength": 1},
                "new_value": {"type": "string", "minLength": 1},
            },
            "required": ["fact_id", "new_value"],
        },
    },
    {
        "name": "sallim_op_propose",
        "description": "아티팩트의 특정 자리(path)에 수정 연산(op)을 제안한다. 대상 아티팩트가 없으면 placed_by='ai'로 자동 생성하며, 주인이 고친 자리는 yields_to_owner로 보호된다.",
        "inputSchema": {
            "type": "object",
            "additionalProperties": False,
            "properties": {
                "matter_id": {"type": "string", "minLength": 1},
                "artifact_id": {"type": "string", "minLength": 1},
                "path": {"type": "string", "minLength": 1},
                "new_val": {"type": "string"},
                "kind": {"type": "string", "enum": ["card", "table", "lens_spec", "notice"]},
                "title": {"type": "string", "minLength": 1},
            },
            "required": ["matter_id", "artifact_id", "path", "new_val"],
        },
    },
    {
        "name": "sallim_publish",
        "description": "{f:anchor} 자리표만 사용하는 파생 화면(view_artifact)을 발행한다. 서버가 실제 장부 사실로 직접 렌더링·대조하여 생숫자와 거짓 값을 차단한다.",
        "inputSchema": {
            "type": "object",
            "additionalProperties": False,
            "properties": {
                "matter_id": {"type": "string", "minLength": 1},
                "occ": {"type": "string", "minLength": 1},
                "template": {"type": "string", "minLength": 1},
                "rendered": {"type": "string"},
                "checked_at": {"type": "string"},
            },
            "required": ["matter_id", "occ", "template"],
        },
    },
    {
        "name": "sallim_effect_propose",
        "description": "외부 발송·예약 초안(effect)을 대문에 신청한다. 실제 발송은 주인의 네이티브 도장 결재가 있어야만 나간다.",
        "inputSchema": {
            "type": "object",
            "additionalProperties": False,
            "properties": {
                "matter_id": {"type": "string", "minLength": 1},
                "contact_id": {"type": "string", "minLength": 1},
                "envelope_id": {"type": "string", "minLength": 1},
                "verb": {"type": "string", "minLength": 1},
                "cls": {"type": "string", "enum": ["R0", "R1", "R2", "R3"]},
                "occ": {"type": "string", "minLength": 1},
                "purpose": {"type": "string", "minLength": 1},
                "body": {"type": "string", "minLength": 1},
                "fact_refs": {"type": "array", "items": {"type": "string", "minLength": 1}},
            },
            "required": ["matter_id", "contact_id", "envelope_id", "occ", "purpose", "body"],
        },
    },
    {
        "name": "sallim_ask",
        "description": "확실하지 않거나 주인 확인이 필요할 때 선택지를 묻는 질문(ask)을 등록한다.",
        "inputSchema": {
            "type": "object",
            "additionalProperties": False,
            "properties": {
                "matter_id": {"type": "string", "minLength": 1},
                "about": {"type": "string", "minLength": 1},
                "question": {"type": "string", "minLength": 1},
                "options": {"type": "array", "minItems": 1, "items": {"type": "string", "minLength": 1}},
            },
            "required": ["matter_id", "about", "question", "options"],
        },
    },
    {
        "name": "sallim_note",
        "description": "작업 중 발견한 메모 본문을 장부(note)에 영구 저장한다.",
        "inputSchema": {
            "type": "object",
            "additionalProperties": False,
            "properties": {
                "matter_id": {"type": "string", "minLength": 1},
                "note": {"type": "string", "minLength": 1},
                "model": {"type": "string", "minLength": 1},
            },
            "required": ["matter_id", "note"],
        },
    },
    {
        "name": "sallim_finish",
        "description": "현재 두뇌의 작업 가설, 검증된 근거 ID, 미결 제안을 모델 중립 인수인계표(wake v2)에 저장하고 실행 영수증을 남긴다.",
        "inputSchema": {
            "type": "object",
            "additionalProperties": False,
            "properties": {
                "matter_id": {"type": "string", "minLength": 1},
                "hypothesis": {"type": "string", "minLength": 1},
                "verified_fact_ids": {"type": "array", "items": {"type": "string", "minLength": 1}},
                "open_proposals": {"type": "array", "items": {"type": "string"}},
                "last_model": {"type": "string", "minLength": 1},
                "handoff_reason": {"type": "string"},
                "status": {"type": "string", "enum": ["completed", "waiting_owner", "handoff", "interrupted"]},
                "todos": {"type": "array", "items": {"type": "string"}},
                "run_id": {"type": "string"},
            },
            "required": ["matter_id", "hypothesis", "last_model"],
        },
    },
    # ── AI 생산성 · M2 · M4 확장 8종 ──────────────────────────────────────
    {
        "name": "sallim_docs",
        "description": "건 안의 문서 목록, 상태(indexed/needs_ocr/failed/changed), 문항 범위, 표 개수, 중복(same_as)을 조회한다. total(전체 개수)·returned·truncated·next_cursor를 정직하게 반환한다.",
        "inputSchema": {
            "type": "object",
            "additionalProperties": False,
            "properties": {
                "matter_id": {"type": "string", "minLength": 1},
                "match": {
                    "oneOf": [
                        {"type": "string", "minLength": 1},
                        {"type": "array", "minItems": 1, "items": {"type": "string", "minLength": 1}},
                    ]
                },
                "limit": {"type": "integer", "minimum": 1, "maximum": 100},
                "cursor": {"type": "integer", "minimum": 0, "description": "페이지네이션 시작 오프셋 (기본 0)"},
            },
        },
    },
    {
        "name": "sallim_read",
        "description": "특정 문서의 지정 문항(q) 또는 연속 본문을 표 구조 그대로 이어서 읽는다. 남으면 next 커서를 준다.",
        "inputSchema": {
            "type": "object",
            "additionalProperties": False,
            "properties": {
                "doc": {"type": "string", "minLength": 1, "description": "D1, blob_id 또는 파일명 일부"},
                "matter_id": {"type": "string", "minLength": 1},
                "q": {
                    "oneOf": [
                        {"type": "string", "minLength": 1},
                        {"type": "array", "minItems": 1, "items": {"type": "string", "minLength": 1}},
                    ]
                },
                "start": {"type": "integer", "minimum": 1},
                "max_chars": {"type": "integer", "minimum": 200, "maximum": 30000},
                "notes": {"type": "boolean", "description": "미주(정답·해설) 포함 여부"},
            },
            "required": ["doc"],
        },
    },
    {
        "name": "sallim_open_batch",
        "description": "여러 블록 ID를 앞뒤 문맥과 함께 단 1회 호출로 열람한다.",
        "inputSchema": {
            "type": "object",
            "additionalProperties": False,
            "properties": {
                "ids": {"type": "array", "minItems": 1, "items": {"type": "integer", "minimum": 1}},
                "context": {"type": "integer", "minimum": 0, "maximum": 5},
                "max_chars": {"type": "integer", "minimum": 200, "maximum": 30000},
            },
            "required": ["ids"],
        },
    },
    {
        "name": "sallim_table",
        "description": "문서·엑셀의 구조화 표(T1 또는 D1!시트명)를 행·열·필터(where, select)와 header_by 근거와 함께 조회한다.",
        "inputSchema": {
            "type": "object",
            "additionalProperties": False,
            "properties": {
                "table": {"type": "string", "minLength": 1, "description": "T1 또는 D1!시트명"},
                "matter_id": {"type": "string", "minLength": 1},
                "rows": {"type": "array", "minItems": 2, "items": {"type": "integer", "minimum": 1}},
                "where": {"type": "object"},
                "select": {"type": "array", "minItems": 1, "items": {"type": "string", "minLength": 1}},
                "limit": {"type": "integer", "minimum": 1, "maximum": 500},
            },
            "required": ["table"],
        },
    },
    {
        "name": "sallim_match",
        "description": "표의 한 열 전체(예: 교재 표현 1,080개)를 대상 문서들과 활용형·끼움말까지 단 1회 호출로 고속 교차 대조한다.",
        "inputSchema": {
            "type": "object",
            "additionalProperties": False,
            "properties": {
                "left": {"type": "string", "pattern": r"^[^!]+!.+$", "description": "D1!시트!열 또는 T1!열"},
                "right": {
                    "oneOf": [
                        {"type": "string", "minLength": 1},
                        {"type": "array", "minItems": 1, "items": {"type": "string", "minLength": 1}},
                    ]
                },
                "matter_id": {"type": "string", "minLength": 1},
                "mode": {"type": "string", "enum": ["inflect"]},
                "limit": {"type": "integer", "minimum": 1, "maximum": 1000},
            },
            "required": ["left", "right"],
        },
    },
    {
        "name": "sallim_reindex",
        "description": "이미 허락·등록된 문서가 원본에서 변경되었을 때 안전하게 다시 색인한다(임의 경로 불가).",
        "inputSchema": {
            "type": "object",
            "additionalProperties": False,
            "properties": {
                "doc": {"type": "string", "minLength": 1, "description": "D1 또는 blob_id"},
                "matter_id": {"type": "string", "minLength": 1},
                "ocr_scans": {"type": "boolean"},
            },
            "required": ["doc"],
        },
    },
    {
        "name": "sallim_look",
        "description": "스캔본 PDF의 특정 쪽(1-based)이나 색인된 그림/표 이미지를 리사이즈해 MCP 멀티모달 image(base64) 내용과 메타데이터로 직접 반환한다.",
        "inputSchema": {
            "type": "object",
            "additionalProperties": False,
            "properties": {
                "doc": {"type": "string", "minLength": 1, "description": "D1, blob_id 또는 파일명 일부"},
                "blob_id": {"type": "string", "minLength": 1, "description": "doc 대신 직접 blob_id를 지정할 때 사용"},
                "page": {"type": "integer", "minimum": 1, "description": "PDF 1-based 쪽 번호 (기본 1)"},
                "matter_id": {"type": "string", "minLength": 1},
                "scale": {"type": "number", "minimum": 0.5, "maximum": 4.0, "description": "렌더링 배율 (기본 2.0)"},
            },
        },
    },
    {
        "name": "sallim_scout_web",
        "description": "M2 빈손 공개 웹 심부름꾼. 동결된 봉투(web.search)와 공개 키워드 쪽지로만 격리 조회해 등급 1(web_fact) 참고 자료로 반입한다.",
        "inputSchema": {
            "type": "object",
            "additionalProperties": False,
            "properties": {
                "matter_id": {"type": "string", "minLength": 1},
                "envelope_id": {"type": "string", "minLength": 1},
                "provider": {"type": "string", "enum": ["public-edu-fixture", "public-wikipedia-ko", "public-holiday-kr"]},
                "keywords": {"type": "array", "minItems": 1, "items": {"type": "string", "minLength": 1}},
                "plan_id": {"type": "string", "minLength": 1},
            },
            "required": ["matter_id", "envelope_id"],
        },
    },
    {
        "name": "sallim_export_doc",
        "description": (
            "M4 무손상 4종 문서 출고(xlsx, hwpx, pdf, html) 및 독립 검증·사슬형 출고 증명서 발급. "
            "출처 없는 생숫자, 알 수 없는 blocks 키(E_SPEC), 수식 불일치(E_FORMULA) 또는 검증 실패 파일은 출고 거부된다. "
            "blocks 허용 형식 3종: "
            "(1) heading: {'t':'heading','level':1,'runs':['제목']} "
            "(2) para: {'t':'para','runs':['문장', {'v':3.6,'from':'unit:12'}, {'f':'SUM({표1!배점})','type':'num1'}, {'v':'밑줄','u':true}]} (text/content 키 불가, 반드시 runs 배열!) "
            "(3) table: {'t':'table','id':'표1','sheet':'시트명','columns':[{'title':'문항','type':'text','role':'label'},{'title':'배점','type':'num1'}],'rows':[[{'v':'1','from':'label'},{'v':3.6,'from':'unit:12'}],[{'v':'합계'},{'f':'SUM({표1!배점})'}]],'summary_rows':1,'rows_from':{'table':'T1','select':['문항','배점'],'where':{}}}. "
            "지원 열 type: 'text'|'int'|'num1'|'pct'|'date'. 수식 참조: 같은 줄 [@열], 표 {표ID!열}. 목록은 para 여러 개 또는 table로 표현."
        ),
        "inputSchema": {
            "type": "object",
            "additionalProperties": False,
            "properties": {
                "matter_id": {"type": "string", "minLength": 1},
                "occ": {"type": "string", "minLength": 1},
                "title": {"type": "string", "minLength": 1},
                "blocks": {
                    "type": "array",
                    "minItems": 1,
                    "description": (
                        "문서 블록 배열. 각 원소는 t ∈ {'heading','para','table'} 객체여야 한다. "
                        "heading={t,level?,runs}, para={t,runs}, table={t,id,sheet?,columns,rows?,rows_from?,summary_rows?,sheet_only?}. "
                        "run은 문자열 또는 {v,from?,u?,type?} 또는 {f,type?}. cell은 스칼라 또는 {v,from?,type?} 또는 {f,type?}."
                    ),
                    "items": {"type": "object"},
                },
                "formats": {
                    "type": "array",
                    "minItems": 1,
                    "items": {"type": "string", "enum": ["xlsx", "hwpx", "pdf", "html"]},
                },
                "dry_run": {"type": "boolean"},
                "base_version": {"type": "integer", "minimum": 0},
            },
            "required": ["matter_id", "occ", "title", "blocks", "formats"],
        },
    },
    {
        "name": "sallim_browse",
        "description": "자율 인터랙티브 웹 브라우저 조작·스크린샷 보고 엔진. 비영구 WKWebView로 웹사이트 접속·검색어 입력·클릭·동적 표 추출·증거 PNG 캡처를 수행하고 등급 1(web_fact)로 반입한다. 캡차/사람 확인 감지 시 즉시 중단해 sallim_ask로 넘기며, 최종 제출(propose_submit)은 자동 클릭하지 않고 네이티브 도장 결재(effect draft)로 올린다.",
        "inputSchema": {
            "type": "object",
            "additionalProperties": False,
            "properties": {
                "matter_id": {"type": "string", "minLength": 1},
                "envelope_id": {"type": "string", "minLength": 1},
                "url": {"type": "string", "minLength": 1},
                "steps": {
                    "type": "array",
                    "items": {
                        "type": "object",
                        "properties": {
                            "op": {
                                "type": "string",
                                "enum": [
                                    "goto",
                                    "fill",
                                    "click",
                                    "press",
                                    "scroll",
                                    "wait",
                                    "extract",
                                    "screenshot",
                                    "propose_submit",
                                ],
                            },
                            "url": {"type": "string"},
                            "selector": {"type": "string"},
                            "value": {"type": "string"},
                            "key": {"type": "string"},
                            "x": {"type": "integer"},
                            "y": {"type": "integer"},
                            "ms": {"type": "integer", "minimum": 0, "maximum": 10000},
                            "label": {"type": "string"},
                            "summary": {"type": "string"},
                        },
                        "required": ["op"],
                    },
                },
                "goal": {"type": "string"},
                "mode": {"type": "string", "enum": ["public", "aside_prepare"]},
                "timeout_sec": {"type": "integer", "minimum": 5, "maximum": 120},
            },
            "required": ["matter_id", "url"],
        },
    },
    # ── Phase 3C~3G + Phase 5 + v3 멀티모델 확장 7종 ──────────────────────
    KORDEL_APP_CONTROL_TOOL_DEFINITION,
    KORDEL_VOICE_CALL_TOOL_DEFINITION,
    KORDEL_INSTALL_APP_TOOL_DEFINITION,
    KORDEL_CODING_WORKSHOP_TOOL_DEFINITION,
    KORDEL_VM_BRIDGE_TOOL_DEFINITION,
    KORDEL_VOICE_MESSENGER_TOOL_DEFINITION,
    KORDEL_ROUNDTABLE_TOOL_DEFINITION,
    KORDEL_MEDIA_LOUNGE_TOOL_DEFINITION,
    KORDEL_MESSENGER_HUB_TOOL_DEFINITION,
]

TOOL_MAP: dict[str, dict[str, Any]] = {t["name"]: t for t in TOOL_DEFINITIONS}
assert len(TOOL_DEFINITIONS) == 31
assert set(CORE_TOOL_NAMES) | set(EXTENDED_TOOL_NAMES) | set(PHASE3_TOOL_NAMES) == set(TOOL_MAP.keys())


class SallimMCPDispatcher:
    """28개 Kordel/살림 시스템콜을 Ledger 및 Phase 3/5 서브시스템으로 안전하게 라우팅하는 MCP 디스패처."""

    def __init__(self, ledger: Ledger, *, run_id: str | None = None) -> None:
        self.ledger = ledger
        self.run_id = run_id or os.environ.get("SALLIM_RUN_ID") or None
        self.protocol_version = DEFAULT_PROTOCOL_VERSION
        self._gui_ctrl: DesktopGUIController | None = None
        self._exe_repackager: KordelExeRepackager | None = None
        self._workshop: KordelCodingWorkshop | None = None
        self._vm_bridge: KordelGuestRuntimeBridge | None = None
        self._voice_store: VoiceCallLedgerStore | None = None
        self._voice_messenger: KordelVoiceMessengerRelay | None = None
        self._messenger_hub: KordelMessengerHub | None = None

    def _phase3_root(self) -> Path:
        root = self.ledger.db_path.parent / "phase3_state"
        root.mkdir(parents=True, exist_ok=True)
        return root

    def _get_gui_controller(self) -> DesktopGUIController:
        if self._gui_ctrl is None:
            self._gui_ctrl = DesktopGUIController()
        return self._gui_ctrl

    def _get_exe_repackager(self) -> KordelExeRepackager:
        if self._exe_repackager is None:
            root = self._phase3_root() / "exe_repackager"
            self._exe_repackager = KordelExeRepackager(
                install_root=root / "install",
                ledger_db_path=root / "install_ledger.db",
                witness_db_path=root / "install_witness.db",
            )
        return self._exe_repackager

    def _get_workshop(self) -> KordelCodingWorkshop:
        if self._workshop is None:
            root = self._phase3_root() / "workshop"
            self._workshop = KordelCodingWorkshop(
                root,
                worktrees_root=root / "worktrees",
            )
        return self._workshop

    def _get_vm_bridge(self) -> KordelGuestRuntimeBridge:
        if self._vm_bridge is None:
            root = self._phase3_root() / "vm_bridge"
            self._vm_bridge = KordelGuestRuntimeBridge(
                state_dir=root,
            )
        return self._vm_bridge

    def _get_voice_store(self) -> VoiceCallLedgerStore:
        if self._voice_store is None:
            import secrets as _secrets

            root = self._phase3_root() / "voice_call"
            root.mkdir(parents=True, exist_ok=True)
            self._voice_store = VoiceCallLedgerStore(root / "voice_ledger.db", _secrets.token_bytes(32))
        return self._voice_store

    def _get_voice_messenger(self) -> KordelVoiceMessengerRelay:
        if self._voice_messenger is None:
            root = self._phase3_root() / "voice_messenger"
            self._voice_messenger = KordelVoiceMessengerRelay(root, ledger=self.ledger)
        return self._voice_messenger

    def _get_messenger_hub(self) -> KordelMessengerHub:
        if self._messenger_hub is None:
            self._messenger_hub = KordelMessengerHub(
                self.ledger,
                voice_messenger=self._get_voice_messenger(),
                witness_db_path=self._phase3_root() / "messenger_hub_witness.db",
            )
        return self._messenger_hub

    def _require_unlocked_matter(self, matter_id: str) -> dict[str, Any]:
        m = self.ledger.get_matter(matter_id, include_locked=False)
        if m is None:
            raise DomainRefusal("NOT_VISIBLE", "건을 찾을 수 없거나 잠긴 서랍입니다.")
        return m

    def _summarize_docs(
        self,
        *,
        matter_id: str | None = None,
        match: str | list[str] | None = None,
        limit: int = 30,
        cursor: int = 0,
    ) -> tuple[list[dict[str, Any]], int, int | None]:
        blob_to_handle, handle_to_blob = build_doc_handles(self.ledger, matter_id=matter_id, include_locked=False)
        allowed = resolve_doc_filter(self.ledger, match, matter_id=matter_id, include_locked=False) if match else None
        matched_pairs = [
            (handle, bl)
            for handle, bl in handle_to_blob.items()
            if allowed is None or bl["id"] in allowed
        ]
        total_matching = len(matched_pairs)
        offset = max(0, int(cursor))
        page_pairs = matched_pairs[offset : offset + max(1, int(limit))]
        out: list[dict[str, Any]] = []
        with self.ledger.connect() as conn:
            for handle, bl in page_pairs:
                bid = bl["id"]
                blk_cnt = int(conn.execute("SELECT COUNT(*) FROM block WHERE blob_id = ?", (bid,)).fetchone()[0])
                q_rows = conn.execute(
                    "SELECT DISTINCT question_no FROM block WHERE blob_id = ? AND question_no IS NOT NULL ORDER BY ord ASC",
                    (bid,),
                ).fetchall()
                qs = [r["question_no"] for r in q_rows]
                q_summary = f"{qs[0]}~{qs[-1]} ({len(qs)})" if len(qs) >= 2 else (qs[0] if qs else "")
                tbl_rows = conn.execute("SELECT id, name FROM doc_table WHERE blob_id = ? ORDER BY id ASC", (bid,)).fetchall()
                changed = is_source_changed(bl["path"], bl["size"], bl["mtime"])
                same_h = blob_to_handle.get(bl["same_as_blob_id"]) if bl.get("same_as_blob_id") else None
                item: dict[str, Any] = {
                    "doc": handle,
                    "blob_id": bid,
                    "matter_id": bl["matter_id"],
                    "name": Path(bl["path"]).name,
                    "status": "changed" if changed else bl.get("ingest_status", "indexed"),
                    "ingest_status": bl.get("ingest_status", "indexed"),
                    "units": blk_cnt,
                    "tables": len(tbl_rows),
                    "table_names": [f"T{t['id']}:{t['name']}" for t in tbl_rows[:8]],
                    "source_changed": changed,
                }
                if q_summary:
                    item["questions"] = q_summary
                if same_h:
                    item["same_as"] = same_h
                if bl.get("ingest_note"):
                    item["note"] = bl["ingest_note"][:120]
                out.append(item)
        next_cur = (offset + len(out)) if (offset + len(out)) < total_matching else None
        return out, total_matching, next_cur

    def _record_step(
        self,
        tool: str,
        outcome: str,
        *,
        error_code: str = "",
        object_type: str = "",
        object_id: str = "",
        detail: dict[str, Any] | None = None,
        event_seq: int | None = None,
    ) -> None:
        if self.run_id:
            self.ledger.record_run_step(
                self.run_id,
                tool,
                outcome,
                error_code=error_code,
                object_type=object_type,
                object_id=object_id,
                detail=detail,
                event_seq=event_seq,
            )

    def call_tool(self, name: str, args: dict[str, Any]) -> dict[str, Any]:
        if name not in TOOL_MAP:
            raise DomainRefusal(
                "INVALID_ARGUMENT",
                f"알 수 없는 시스템콜입니다: {name}",
                context={"unknown_tool": name, "available_tools": sorted(TOOL_MAP.keys())},
            )

        args = validate_tool_args(TOOL_MAP[name], args)

        try:
            res = self._dispatch(name, args)
        except Exception as exc:
            refusal = classify_exception(exc, operation=name)
            obj_id = str(
                args.get("artifact_id")
                or args.get("fact_id")
                or args.get("block_id")
                or args.get("doc")
                or args.get("matter_id")
                or ""
            )
            err_detail: dict[str, Any] = {"detail": refusal.error[:140]}
            if args.get("path"):
                err_detail["path"] = str(args["path"])[:80]
            self._record_step(
                name,
                "refused",
                error_code=refusal.code,
                object_id=obj_id,
                detail=err_detail,
            )
            raise refusal from exc

        return res

    def _dispatch(self, name: str, args: dict[str, Any]) -> dict[str, Any]:
        if name == "sallim_wake":
            mid = args.get("matter_id")
            matters_raw = self.ledger.list_matters(include_locked=False)
            matters_out: list[dict[str, Any]] = []
            with self.ledger.connect() as conn:
                for m in matters_raw:
                    m_id = m["id"]
                    d_cnt = int(conn.execute("SELECT COUNT(*) FROM blob WHERE matter_id = ?", (m_id,)).fetchone()[0])
                    a_cnt = int(
                        conn.execute("SELECT COUNT(*) FROM ask WHERE matter_id = ? AND state = 'queued'", (m_id,)).fetchone()[0]
                    )
                    matters_out.append(
                        {
                            "id": m_id,
                            "title": m["title"],
                            "status": m["status"],
                            "docs_count": d_cnt,
                            "open_asks": a_cnt,
                        }
                    )
            wake = self.ledger.load_wake(mid, include_locked=False) if mid else None
            self._record_step(name, "ok", object_type="matter", object_id=mid or "")
            return {"ok": True, "matters": matters_out, "wake": wake}

        if name == "sallim_take":
            mid = args["matter_id"]
            matter = self._require_unlocked_matter(mid)
            max_docs = int(args.get("max_docs", 20))
            include = set(args.get("include") or [])

            docs, docs_total, docs_next = self._summarize_docs(matter_id=mid, limit=max_docs)
            all_facts = self.ledger.list_facts(mid, include_locked=False)
            # 10MB 폭탄 방지: 총 개수 + 핵심 사실 최대 15건만 간결 DTO로 압축!
            key_facts = [
                {
                    "id": f["id"],
                    "key": f["key"],
                    "value": str(f["value"])[:120] if f["value"] is not None else "",
                    "grade": f["grade"],
                    "anchor": f["anchor"],
                    "encrypted": bool(f.get("encrypted")),
                    "checked_at": f["checked_at"],
                }
                for f in all_facts[:15]
            ]
            wake = self.ledger.load_wake(mid, include_locked=False)
            asks = self.ledger.list_asks(mid, include_answered=True, limit=12)
            notes = self.ledger.list_notes(mid, limit=6)
            effects = self.ledger.list_effects_summary(mid)
            web_facts = self.ledger.list_web_facts(mid)

            with self.ledger.connect() as conn:
                artifacts = [
                    {
                        "id": r["id"],
                        "title": r["title"],
                        "kind": r["kind"],
                        "placed_by": r["placed_by"],
                    }
                    for r in conn.execute(
                        "SELECT id, title, kind, placed_by FROM artifact WHERE matter_id = ? ORDER BY updated_at DESC LIMIT 12",
                        (mid,),
                    ).fetchall()
                ]
                views = [
                    {
                        "id": r["id"],
                        "occ": r["occ"],
                        "input_gen": r["input_gen"],
                        "rendered": r["rendered"][:240],
                        "checked_at": r["checked_at"],
                    }
                    for r in conn.execute(
                        "SELECT id, occ, input_gen, rendered, checked_at FROM view_artifact WHERE matter_id = ? ORDER BY created_at DESC LIMIT 6",
                        (mid,),
                    ).fetchall()
                ]
                contacts = [
                    {"id": r["id"], "name": r["name"], "channel": r["channel"], "status": r["status"]}
                    for r in conn.execute("SELECT id, name, channel, status FROM contact ORDER BY id ASC LIMIT 12").fetchall()
                ]
                envelopes = [
                    {
                        "id": r["id"],
                        "verbs": json.loads(r["allowed_verbs_json"]),
                        "contacts": json.loads(r["allowed_contacts_json"]),
                        "expires_at": r["expires_at"],
                    }
                    for r in conn.execute(
                        "SELECT id, allowed_verbs_json, allowed_contacts_json, expires_at FROM envelope WHERE matter_id = ? ORDER BY frozen_at DESC LIMIT 8",
                        (mid,),
                    ).fetchall()
                ]

            res: dict[str, Any] = {
                "ok": True,
                "matter": {"id": matter["id"], "title": matter["title"], "status": matter["status"], "hush": bool(matter["hush"])},
                "docs": docs,
                "docs_total": docs_total,
                "docs_returned": len(docs),
                "docs_truncated": len(docs) < docs_total,
                "docs_next_cursor": docs_next,
                "facts_count": len(all_facts),
                "facts": key_facts,
                "facts_truncated": len(all_facts) > len(key_facts),
                "artifacts": artifacts,
                "views": views,
                "asks": asks,
                "notes": notes,
                "contacts": contacts,
                "envelopes": envelopes,
                "pending_effects": effects,
                "public_evidence_count": len(web_facts),
                "wake": wake,
            }
            if "public_evidence" in include:
                res["public_evidence"] = web_facts[:10]
            self._record_step(name, "ok", object_type="matter", object_id=mid)
            return res

        if name == "sallim_find":
            res = search_blocks(
                self.ledger,
                args["query"],
                matter_id=args.get("matter_id"),
                docs=args.get("docs"),
                kinds=args.get("kinds"),
                limit=int(args.get("limit", 5)),
                context=int(args.get("context", 0)),
                max_chars=int(args.get("max_chars", 260)),
                include_locked=False,
            )
            self._record_step(name, "ok", detail={"query": args["query"][:60], "match": res["match"], "total": res["total"]})
            return res

        if name == "sallim_open":
            bid = args.get("block_id")
            blob_id = args.get("blob_id")
            if (bid is None) == (blob_id is None):
                raise DomainRefusal("EXACTLY_ONE_ID", "block_id 또는 blob_id 중 정확히 하나만 지정해야 합니다.")
            blob_to_handle, _ = build_doc_handles(self.ledger, include_locked=False)
            with self.ledger.connect() as conn:
                if bid is not None:
                    row = conn.execute(
                        """
                        SELECT b.*, bl.path, bl.sha256, bl.size AS file_size, bl.mtime AS file_mtime, m.locked
                        FROM block b
                        JOIN blob bl ON bl.id = b.blob_id
                        JOIN matter m ON m.id = b.matter_id
                        WHERE b.id = ?
                        """,
                        (int(bid),),
                    ).fetchone()
                    if row is None or row["locked"]:
                        raise DomainRefusal("NOT_VISIBLE", "블록을 찾을 수 없거나 잠긴 서랍입니다.")
                    changed = is_source_changed(row["path"], row["file_size"], row["file_mtime"])
                    blk_d = dict(row)
                    blk_d["doc"] = blob_to_handle.get(row["blob_id"], row["blob_id"])
                    blk_d["source_changed"] = changed
                    self._record_step(
                        name,
                        "ok",
                        object_type="block",
                        object_id=str(bid),
                        detail={"anchor": row["anchor"], "blob_id": row["blob_id"]},
                    )
                    return {"ok": True, "total": 1, "next_cursor": None, "source_changed": changed, "block": blk_d}

                # blob_id 열기 (페이지네이션: start, limit, total, next_cursor 명시!)
                bl = conn.execute(
                    "SELECT bl.*, m.locked FROM blob bl JOIN matter m ON m.id = bl.matter_id WHERE bl.id = ?",
                    (blob_id,),
                ).fetchone()
                if bl is None or bl["locked"]:
                    raise DomainRefusal("NOT_VISIBLE", "문서를 찾을 수 없거나 잠긴 서랍입니다.")
                start = int(args.get("start", 0))
                lim = int(args.get("limit", 40))
                total = int(conn.execute("SELECT COUNT(*) FROM block WHERE blob_id = ?", (blob_id,)).fetchone()[0])
                rows = conn.execute(
                    """
                    SELECT b.*, bl.path, bl.sha256
                    FROM block b JOIN blob bl ON bl.id = b.blob_id
                    WHERE b.blob_id = ?
                    ORDER BY b.ord ASC
                    LIMIT ? OFFSET ?
                    """,
                    (blob_id, lim, start),
                ).fetchall()
                changed = is_source_changed(bl["path"], bl["size"], bl["mtime"])
                next_cur = (start + len(rows)) if (start + len(rows)) < total else None
                self._record_step(name, "ok", object_type="blob", object_id=str(blob_id))
                return {
                    "ok": True,
                    "doc": blob_to_handle.get(str(blob_id), str(blob_id)),
                    "blob_id": blob_id,
                    "total": total,
                    "next_cursor": next_cur,
                    "source_changed": changed,
                    "blocks": [dict(r) for r in rows],
                }

        if name == "sallim_claim":
            mid = args["matter_id"]
            self._require_unlocked_matter(mid)
            req_grade = args.get("grade")
            if req_grade is not None and int(req_grade) > 2:
                raise DomainRefusal(
                    "INVALID_GRADE",
                    f"AI 집사는 사실 등급을 {req_grade}로 자가 승격할 수 없습니다(최대 2, 원본 자동추출 3·주인확정 4는 서버/주인 전용).",
                )

            src_blob = args.get("source_blob_id")
            anchor_norm = normalize_nfc(args["anchor"]).strip()
            anchor_low = anchor_norm.lower()
            src_low = str(src_blob or "").strip().lower()

            # 웹/플러그인 출처의 등급 2 이상 세탁 원천 차단
            if anchor_low.startswith(("web:", "plugin:")) or src_low.startswith(("web:", "plugin:")):
                if req_grade is not None and int(req_grade) >= 2:
                    raise DomainRefusal(
                        "WEB_UNTRUSTED",
                        "웹/플러그인 참고 출처는 등급 2 이상 검증 사실로 승격할 수 없습니다.",
                    )
                server_grade = 1
                src_blob = None
            elif src_blob:
                with self.ledger.connect() as conn:
                    brow = conn.execute(
                        "SELECT bl.id, bl.matter_id, m.locked FROM blob bl JOIN matter m ON m.id = bl.matter_id WHERE bl.id = ?",
                        (src_blob,),
                    ).fetchone()
                    if brow is None or brow["matter_id"] != mid or brow["locked"]:
                        raise DomainRefusal("EVIDENCE_REQUIRED", f"현재 열린 건에 속한 원본 문서({src_blob})를 찾을 수 없습니다.")
                    val_norm = normalize_nfc(args["value"]).strip().lower()
                    blk_rows = conn.execute(
                        "SELECT anchor, text FROM block WHERE blob_id = ? AND matter_id = ?",
                        (src_blob, mid),
                    ).fetchall()
                    # 값은 반드시 지정한 anchor 자리의 블록 안에서 확인되어야 한다!
                    anchor_blocks = [
                        r for r in blk_rows
                        if anchor_norm and (
                            anchor_norm == normalize_nfc(r["anchor"]).strip()
                            or anchor_norm in normalize_nfc(r["anchor"])
                            or normalize_nfc(r["anchor"]) in anchor_norm
                        )
                    ]
                    if not anchor_blocks:
                        raise DomainRefusal(
                            "EVIDENCE_REQUIRED",
                            f"지정한 문서({src_blob})에서 자리 '{args['anchor']}'를 찾을 수 없습니다.",
                        )
                    matched_in_anchor = any(val_norm and val_norm in normalize_nfc(r["text"]).lower() for r in anchor_blocks)
                    if not matched_in_anchor:
                        raise DomainRefusal(
                            "EVIDENCE_REQUIRED",
                            f"지정한 문서({src_blob})의 자리({args['anchor']})에서 값 '{args['value'][:30]}'을 확인할 수 없습니다.",
                        )
                    server_grade = 2 if (req_grade is None or int(req_grade) >= 2) else max(0, int(req_grade))
            else:
                # 원본 문서 근거(source_blob_id)가 없으면 요청 등급과 무관하게 무조건 등급 1!
                server_grade = 1 if (req_grade is None or int(req_grade) >= 1) else 0

            fid = self.ledger.add_fact(
                mid,
                key=args["key"],
                value=args["value"],
                grade=server_grade,
                source_blob_id=src_blob,
                anchor=args["anchor"],
                actor="steward",
            )
            self._record_step(name, "ok", object_type="fact", object_id=fid, detail={"grade": server_grade})
            return {"ok": True, "fact_id": fid, "grade": server_grade}

        if name == "sallim_fix":
            fid = args["fact_id"]
            with self.ledger.connect() as conn:
                row = conn.execute(
                    "SELECT f.matter_id, m.locked FROM fact f JOIN matter m ON m.id = f.matter_id WHERE f.id = ?",
                    (fid,),
                ).fetchone()
            if row is None or row["locked"]:
                raise DomainRefusal("NOT_VISIBLE", "사실을 찾을 수 없거나 잠긴 서랍입니다.")
            seq = self.ledger.update_fact_value(fid, args["new_value"], actor="steward", guard_verified=True)
            self._record_step(name, "ok", object_type="fact", object_id=fid, event_seq=seq)
            return {"ok": True, "fact_id": fid, "updated_seq": seq}

        if name == "sallim_op_propose":
            mid = args["matter_id"]
            self._require_unlocked_matter(mid)
            op_id = self.ledger.apply_op(
                mid,
                args["artifact_id"],
                args["path"],
                args["new_val"],
                actor="steward",
                voice="none",
                yields_to_owner=True,
                unseen=False,
                auto_create_artifact=True,
                artifact_kind=args.get("kind", "card"),
                artifact_title=args.get("title"),
            )
            self._record_step(name, "ok", object_type="artifact", object_id=args["artifact_id"], detail={"path": args["path"]})
            return {"ok": True, "op_id": op_id, "artifact_id": args["artifact_id"]}

        if name == "sallim_publish":
            mid = args["matter_id"]
            self._require_unlocked_matter(mid)
            view_id = f"view:{len(mid)}:{mid}:{args['occ']}"
            row = self.ledger.publish_view_artifact(
                view_id=view_id,
                matter_id=mid,
                occ=args["occ"],
                template=args["template"],
                rendered=args.get("rendered"),
                checked_at=args.get("checked_at") or now_iso(),
                verify_server_render=True,
            )
            self._record_step(name, "ok", object_type="view_artifact", object_id=view_id)
            return {"ok": True, "view": row}

        if name == "sallim_effect_propose":
            mid = args["matter_id"]
            self._require_unlocked_matter(mid)
            eff = self.ledger.propose_effect(
                matter_id=mid,
                contact_id=args["contact_id"],
                envelope_id=args["envelope_id"],
                verb=args.get("verb", "sms.send"),
                cls=args.get("cls", "R2"),
                occ=args["occ"],
                purpose=args["purpose"],
                body=args["body"],
                fact_refs=args.get("fact_refs") or [],
                actor="steward",
            )
            self._record_step(name, "ok", object_type="effect", object_id=eff["id"])
            return {"ok": True, "effect_id": eff["id"], "digest": eff["digest"], "state": eff["state"]}

        if name == "sallim_ask":
            mid = args["matter_id"]
            self._require_unlocked_matter(mid)
            ask_row = self.ledger.create_ask(
                mid,
                args["about"],
                args["question"],
                args["options"],
                actor="steward",
                run_id=self.run_id,
            )
            self._record_step(name, "ok", object_type="ask", object_id=ask_row["id"])
            return {"ok": True, "ask_id": ask_row["id"], "deduplicated": ask_row.get("deduplicated", False)}

        if name == "sallim_note":
            mid = args["matter_id"]
            self._require_unlocked_matter(mid)
            res = self.ledger.add_note(mid, args["note"], model=args.get("model", "steward"), run_id=self.run_id)
            self._record_step(name, "ok", object_type="note", object_id=res["note_id"], event_seq=res["event_seq"])
            return {"ok": True, **res}

        if name == "sallim_finish":
            mid = args["matter_id"]
            self._require_unlocked_matter(mid)
            arg_run_id = args.get("run_id")
            # 서버 고정 run_id(SALLIM_RUN_ID) 외 타 실행 ID 위조 차단!
            if self.run_id:
                if arg_run_id and arg_run_id != self.run_id:
                    raise DomainRefusal(
                        "WAKE_STALE",
                        "인자로 다른 실행 ID(run_id)를 위조해 마감할 수 없습니다.",
                    )
                eff_run_id = self.run_id
            else:
                if arg_run_id:
                    # 서버 바인딩 없이 타 brain_run의 run_id를 인자로 위조하는 행위 차단
                    raise DomainRefusal(
                        "WAKE_STALE",
                        "SALLIM_RUN_ID로 바인딩되지 않은 세션은 인자로 run_id를 지정해 마감할 수 없습니다.",
                    )
                eff_run_id = None
            row = self.ledger.save_wake(
                mid,
                hypothesis=args["hypothesis"],
                verified_fact_ids=args.get("verified_fact_ids") or [],
                open_proposals=args.get("open_proposals") or [],
                last_model=args["last_model"],
                handoff_reason=args.get("handoff_reason", "completed"),
                actor="steward",
                run_id=eff_run_id,
                status=args.get("status", "completed"),
                todos=args.get("todos"),
                validate_refs=True,
            )
            self._record_step(name, "ok", object_type="wake", object_id=str(row["id"]), event_seq=row["event_seq"])
            return {"ok": True, "wake_id": row["id"], "run_id": eff_run_id, "event_seq": row["event_seq"], "status": row["status"]}

        # ── 확장 8종 ──────────────────────────────────────────────────────
        if name == "sallim_docs":
            mid = args.get("matter_id")
            if mid:
                self._require_unlocked_matter(mid)
            lim = int(args.get("limit", 30))
            cur = int(args.get("cursor", 0))
            docs, total_matching, next_cur = self._summarize_docs(
                matter_id=mid, match=args.get("match"), limit=lim, cursor=cur
            )
            self._record_step(name, "ok", object_type="matter", object_id=mid or "")
            return {
                "ok": True,
                "total": total_matching,
                "returned": len(docs),
                "truncated": next_cur is not None,
                "next_cursor": next_cur,
                "docs": docs,
            }

        if name == "sallim_read":
            doc_spec = args["doc"]
            mid = args.get("matter_id")
            if mid:
                self._require_unlocked_matter(mid)
            doc_rec = resolve_single_doc(self.ledger, doc_spec, matter_id=mid, include_locked=False)
            blob_id = doc_rec["id"]
            doc_handle = doc_rec["doc"]
            include_notes = bool(args.get("notes", False))
            max_chars = int(args.get("max_chars", 8000))
            q_filter = args.get("q")
            start_ord = int(args.get("start", 1))

            with self.ledger.connect() as conn:
                bl = conn.execute("SELECT * FROM blob WHERE id = ?", (blob_id,)).fetchone()
                all_rows = conn.execute(
                    """
                    SELECT id, ord, kind, anchor, text, question_no, table_id
                    FROM block
                    WHERE blob_id = ? AND kind <> 'xlsx_cell'
                    ORDER BY ord ASC
                    """,
                    (blob_id,),
                ).fetchall()

            changed = is_source_changed(bl["path"], bl["size"], bl["mtime"])
            filtered = []
            want_qs = ([q_filter] if isinstance(q_filter, str) else list(q_filter)) if q_filter else None
            for r in all_rows:
                if not include_notes and r["kind"] in ("endnote", "aside"):
                    continue
                if want_qs is not None:
                    if not any(q_match(r["question_no"], wq) for wq in want_qs):
                        continue
                else:
                    if int(r["ord"]) < start_ord:
                        continue
                filtered.append(r)

            items: list[dict[str, Any]] = []
            used_chars = 0
            next_ord: int | None = None
            for idx, r in enumerate(filtered):
                txt = r["text"]
                if items and used_chars + len(txt) > max_chars:
                    next_ord = int(r["ord"])
                    break
                items.append(
                    {
                        "block_id": r["id"],
                        "ord": r["ord"],
                        "kind": r["kind"],
                        "anchor": r["anchor"],
                        "q": r["question_no"],
                        "text": txt,
                    }
                )
                used_chars += len(txt)

            self._record_step(
                name,
                "ok",
                object_type="blob",
                object_id=blob_id,
                detail={"doc": doc_handle, "returned": len(items)},
            )
            return {
                "ok": True,
                "doc": doc_handle,
                "blob_id": blob_id,
                "name": Path(bl["path"]).name,
                "ingest_status": bl["ingest_status"],
                "source_changed": changed,
                "total": len(filtered),
                "returned": len(items),
                "next": next_ord,
                "blocks": items,
            }

        if name == "sallim_open_batch":
            ids = [int(x) for x in args["ids"]]
            ctx_n = int(args.get("context", 0))
            max_chars = int(args.get("max_chars", 10000))
            blob_to_handle, _ = build_doc_handles(self.ledger, include_locked=False)

            items: list[dict[str, Any]] = []
            not_returned: list[int] = []
            unknown: list[int] = []
            used_chars = 0

            with self.ledger.connect() as conn:
                for bid in ids:
                    row = conn.execute(
                        """
                        SELECT b.*, bl.path, bl.size AS file_size, bl.mtime AS file_mtime, m.locked
                        FROM block b
                        JOIN blob bl ON bl.id = b.blob_id
                        JOIN matter m ON m.id = b.matter_id
                        WHERE b.id = ?
                        """,
                        (bid,),
                    ).fetchone()
                    if row is None or row["locked"]:
                        unknown.append(bid)
                        continue
                    txt = row["text"]
                    if items and used_chars + len(txt) > max_chars:
                        not_returned.append(bid)
                        continue
                    entry: dict[str, Any] = {
                        "block_id": row["id"],
                        "doc": blob_to_handle.get(row["blob_id"], row["blob_id"]),
                        "name": Path(row["path"]).name,
                        "anchor": row["anchor"],
                        "q": row["question_no"],
                        "kind": row["kind"],
                        "text": txt,
                        "source_changed": is_source_changed(row["path"], row["file_size"], row["file_mtime"]),
                    }
                    if ctx_n > 0:
                        nbrs = conn.execute(
                            """
                            SELECT id, anchor, text FROM block
                            WHERE blob_id = ? AND ord BETWEEN ? AND ? AND id <> ?
                            ORDER BY ord ASC
                            """,
                            (row["blob_id"], int(row["ord"]) - ctx_n, int(row["ord"]) + ctx_n, bid),
                        ).fetchall()
                        entry["context"] = [{"block_id": n["id"], "anchor": n["anchor"], "text": n["text"]} for n in nbrs]
                    items.append(entry)
                    used_chars += len(txt)

            self._record_step(name, "ok", object_type="block_batch", object_id=",".join(str(x) for x in ids[:5]))
            return {
                "ok": True,
                "returned": len(items),
                "items": items,
                "not_returned": not_returned,
                "unknown": unknown,
            }

        if name == "sallim_table":
            tbl = resolve_table(self.ledger, args["table"], matter_id=args.get("matter_id"))
            columns: list[str] = json.loads(tbl["columns_json"])
            grid: list[list[str]] = json.loads(tbl["grid_json"])
            rownos: list[int] = json.loads(tbl["rownos_json"]) or list(range(1, len(grid) + 1))
            header_row: int | None = tbl["header_row"]

            select_cols: list[str] = args.get("select") or columns
            missing_sel = [c for c in select_cols if c not in columns]
            if missing_sel:
                raise DomainRefusal(
                    "NO_SUCH_COLUMN",
                    f"표 '{tbl['name']}'에 없는 열입니다: {', '.join(missing_sel)}",
                    context={"asked": missing_sel, "have": columns},
                )
            where: dict[str, Any] = args.get("where") or {}
            missing_w = [c for c in where if c not in columns]
            if missing_w:
                raise DomainRefusal(
                    "NO_SUCH_COLUMN",
                    f"where 조건에 없는 열입니다: {', '.join(missing_w)}",
                    context={"asked": missing_w, "have": columns},
                )

            sel_indices = [columns.index(c) for c in select_cols]
            row_range = args.get("rows")
            r_min, r_max = (int(row_range[0]), int(row_range[1])) if row_range else (None, None)
            lim = int(args.get("limit", 100))

            matched_rows: list[list[Any]] = []
            for i, row in enumerate(grid):
                if header_row is not None and i <= header_row:
                    continue
                rno = rownos[i] if i < len(rownos) else (i + 1)
                if r_min is not None and (rno < r_min or rno > r_max):  # type: ignore[operator]
                    continue
                ok = True
                for wk, cond in where.items():
                    wi = columns.index(wk)
                    cell_v = row[wi] if wi < len(row) else ""
                    if isinstance(cond, dict) and "has" in cond:
                        if str(cond["has"]).lower() not in cell_v.lower():
                            ok = False
                            break
                    else:
                        if cell_v.strip() != str(cond).strip():
                            ok = False
                            break
                if ok:
                    matched_rows.append([rno, *(row[j] if j < len(row) else "" for j in sel_indices)])

            self._record_step(name, "ok", object_type="table", object_id=f"T{tbl['id']}")
            return {
                "ok": True,
                "table_id": f"T{tbl['id']}",
                "doc": tbl["doc"],
                "table": tbl["name"],
                "header_by": tbl["header_by"],
                "columns": ["행", *select_cols],
                "total": len(matched_rows),
                "rows": matched_rows[:lim],
            }

        if name == "sallim_match":
            res = match_table_column_against_docs(
                self.ledger,
                args["left"],
                args["right"],
                matter_id=args.get("matter_id"),
                limit=int(args.get("limit", 200)),
            )
            self._record_step(name, "ok", object_type="match", object_id=args["left"])
            return res

        if name == "sallim_reindex":
            doc_spec = args["doc"]
            mid = args.get("matter_id")
            if mid:
                self._require_unlocked_matter(mid)
            doc_rec = resolve_single_doc(self.ledger, doc_spec, matter_id=mid, include_locked=False)
            blob_id = doc_rec["id"]
            bl = self.ledger.get_blob(blob_id)
            if bl is None:
                raise DomainRefusal("NO_SUCH_DOC", f"문서를 찾을 수 없습니다: {doc_spec}")
            self._require_unlocked_matter(bl["matter_id"])
            fp = Path(bl["path"])
            if not fp.exists():
                raise DomainRefusal("NOT_VISIBLE", f"원본 파일이 디스크에 존재하지 않습니다: {fp.name}")
            ing = ingest_path(
                self.ledger,
                fp,
                matter_id=bl["matter_id"],
                force=True,
                ocr_scans=bool(args.get("ocr_scans", False)),
            )
            self._record_step(name, "ok", object_type="blob", object_id=blob_id)
            return {"ok": True, "doc": doc_rec["doc"], "blob_id": blob_id, "reindex": ing}

        if name == "sallim_look":
            doc_spec = args.get("doc") or args.get("blob_id")
            if not doc_spec:
                raise DomainRefusal("INVALID_ARGUMENT", "doc 또는 blob_id 중 하나는 반드시 지정해야 합니다.")
            mid = args.get("matter_id")
            if mid:
                self._require_unlocked_matter(mid)
            doc_rec = resolve_single_doc(self.ledger, str(doc_spec), matter_id=mid, include_locked=False)
            blob_id = doc_rec["id"]
            handle = doc_rec["doc"]
            bl = self.ledger.get_blob(blob_id)
            if bl is None:
                raise DomainRefusal("NO_SUCH_DOC", f"문서를 찾을 수 없습니다: {doc_spec}")
            self._require_unlocked_matter(bl["matter_id"])
            fp = Path(bl["path"])
            if not fp.exists():
                raise DomainRefusal("NOT_VISIBLE", f"원본 파일이 디스크에 존재하지 않습니다: {fp.name}")
            ext = fp.suffix.lower()
            changed = is_source_changed(bl["path"], bl["size"], bl["mtime"])

            if ext in (".png", ".jpg", ".jpeg", ".heic", ".webp"):
                img_bytes, img_mime, rw, rh = _resize_image_for_mcp(fp, max_dim=1200)
                b64 = base64.b64encode(img_bytes).decode("ascii")
                self._record_step(name, "ok", object_type="blob_image", object_id=blob_id)
                return {
                    "ok": True,
                    "kind": "image",
                    "doc": handle,
                    "blob_id": blob_id,
                    "name": fp.name,
                    "page": 1,
                    "page_count": 1,
                    "image_path": str(fp.resolve()),
                    "width": rw,
                    "height": rh,
                    "size": fp.stat().st_size,
                    "image_mime": img_mime,
                    "image_bytes": len(img_bytes),
                    "has_mcp_image": True,
                    "sha256": bl["sha256"],
                    "source_changed": changed,
                    "_mcp_images": [{"type": "image", "data": b64, "mimeType": img_mime}],
                }

            if ext != ".pdf":
                raise DomainRefusal(
                    "INVALID_ARGUMENT",
                    f"sallim_look은 PDF 또는 이미지 문서 전용입니다(현재 형식: {ext or 'unknown'}). 텍스트/표는 sallim_read 또는 sallim_table을 사용하세요.",
                )

            page = int(args.get("page", 1))
            scale = float(args.get("scale", 2.0))
            cache_dir = self.ledger.db_path.parent / "look_cache"
            cache_dir.mkdir(parents=True, exist_ok=True)
            scale_tag = str(scale).replace(".", "_")
            out_png = cache_dir / f"{bl['sha256'][:12]}_p{page}_s{scale_tag}.png"
            render_res = native_pdf_render(fp, page, out_png, scale=scale)
            if not render_res.get("ok") or not out_png.exists():
                err = str(render_res.get("error") or "pdf_render_failed")
                if "page_out_of_range" in err:
                    raise DomainRefusal(
                        "INVALID_ARGUMENT",
                        f"요청한 쪽({page})이 PDF 전체 쪽수({render_res.get('page_count', '?')}) 범위를 벗어났습니다.",
                    )
                raise DomainRefusal("INTERNAL_ERROR", f"PDF 페이지 렌더링 실패: {err}")

            img_bytes, img_mime, rw, rh = _resize_image_for_mcp(out_png, max_dim=1200)
            b64 = base64.b64encode(img_bytes).decode("ascii")

            self._record_step(name, "ok", object_type="blob_page", object_id=f"{blob_id}#p{page}")
            return {
                "ok": True,
                "kind": "pdf_page",
                "doc": handle,
                "blob_id": blob_id,
                "name": fp.name,
                "page": int(render_res.get("page", page)),
                "page_count": int(render_res.get("page_count", page)),
                "image_path": str(out_png.resolve()),
                "width": int(render_res.get("width", 0)),
                "height": int(render_res.get("height", 0)),
                "resized_width": rw,
                "resized_height": rh,
                "size": out_png.stat().st_size,
                "image_mime": img_mime,
                "image_bytes": len(img_bytes),
                "has_mcp_image": True,
                "sha256": bl["sha256"],
                "source_changed": changed,
                "_mcp_images": [{"type": "image", "data": b64, "mimeType": img_mime}],
            }

        if name == "sallim_scout_web":
            res = run_scout_web(
                self.ledger,
                matter_id=args["matter_id"],
                envelope_id=args["envelope_id"],
                provider=args.get("provider", "public-edu-fixture"),
                keywords=args.get("keywords"),
                plan_id=args.get("plan_id"),
            )
            self._record_step(name, "ok", object_type="scout_job", object_id=res["job_id"])
            return res

        if name == "sallim_export_doc":
            res = export_document(
                self.ledger,
                matter_id=args["matter_id"],
                occ=args["occ"],
                title=args["title"],
                blocks=args["blocks"],
                formats=args["formats"],
                dry_run=bool(args.get("dry_run", False)),
                base_version=args.get("base_version"),
            )
            if not res.get("ok"):
                code = res.get("code") or (res["failures"][0].get("code") if res.get("failures") else "EXPORT_VERIFICATION_FAILED")
                first_detail = (
                    str(res["failures"][0].get("detail") or "")
                    if res.get("failures") and isinstance(res["failures"][0], dict)
                    else ""
                )
                msg = f"출고 검증 실패({code}): {first_detail}" if first_detail else f"출고 검증 실패({code})"
                written_files = res.get("files") or []
                raise DomainRefusal(
                    str(code),
                    msg,
                    side_effect="partial_written" if written_files else "none",
                    context={
                        "failures": res.get("failures", [])[:8],
                        "files": written_files,
                        "version": res.get("version", 0),
                    },
                )
            self._record_step(name, "ok", object_type="export", object_id=res.get("export_id", ""))
            return res

        if name == "sallim_browse":
            res = run_browse_web(
                self.ledger,
                matter_id=args["matter_id"],
                url=args["url"],
                steps=args.get("steps"),
                goal=args.get("goal", ""),
                envelope_id=args.get("envelope_id"),
                mode=args.get("mode", "public"),
                timeout_sec=int(args.get("timeout_sec", 35)),
            )
            self._record_step(
                name,
                "ok",
                object_type="browse_job",
                object_id=str(res.get("job_id") or ""),
                detail={"status": res.get("status"), "final_url": str(res.get("final_url") or "")[:120]},
            )
            return res

        # ── Phase 3C~3G 시스템 확장 5종 ───────────────────────────────────
        if name == "kordel_app_control":
            if args.get("matter_id"):
                self._require_unlocked_matter(str(args["matter_id"]))
            res = kordel_app_control(self._get_gui_controller(), args)
            self._record_step(name, "ok" if res.get("ok") else "error", object_type="desktop_gui", object_id=str(args.get("action", "")))
            return res

        if name in ("kordel_voice_call", "kordel_voice_call_propose"):
            self._require_unlocked_matter(str(args["matter_id"]))
            validate_call_request_schema(args)
            brief = CallBrief(
                owner_name=str(args["owner_name"]),
                purpose_summary=str(args["purpose_summary"]),
                callee_label=str(args["callee_label"]),
                date_candidates=tuple(args["date_candidates"]),
                time_window_candidates=tuple(args["time_window_candidates"]),
                allowed_questions=tuple(args["allowed_questions"]),
                party_size=int(args["party_size"]) if args.get("party_size") is not None else None,
                locale=str(args.get("locale", "ko")),
                voice_mode=str(args.get("voice_mode", "default")),
                max_monetary_commitment_krw=0,
                notes=tuple(args.get("notes") or ()),
            )
            store = self._get_voice_store()
            effect = store.propose_r3_effect(
                matter_id=str(args["matter_id"]),
                envelope_id=str(args["envelope_id"]),
                contact_id=str(args["contact_id"]),
                occurrence=str(args["occurrence"]),
                brief=brief,
            )
            self._record_step(
                "kordel_voice_call", "ok", object_type="voice_call_effect", object_id=str(effect.get("effect_id") or effect.get("id") or "")
            )
            return {"ok": True, "status": "draft_requires_seal", "effect": effect}

        if name == "kordel_install_app":
            if args.get("matter_id"):
                self._require_unlocked_matter(str(args["matter_id"]))
            res = self._get_exe_repackager().handle_mcp_call(args)
            self._record_step(name, "ok" if res.get("ok") else "error", object_type="exe_repackager", object_id=str(args.get("action", "")))
            return res

        if name == "kordel_coding_workshop":
            res = self._get_workshop().handle_mcp_call(args)
            self._record_step(name, "ok" if res.get("ok") else "error", object_type="workshop", object_id=str(args.get("action", "")))
            return res

        if name == "kordel_vm_bridge":
            res = self._get_vm_bridge().handle_mcp_call(args)
            self._record_step(name, "ok" if res.get("ok") else "error", object_type="vm_bridge", object_id=str(args.get("action", "")))
            return res

        if name == "kordel_voice_messenger":
            if args.get("matter_id"):
                self._require_unlocked_matter(str(args["matter_id"]))
            res = self._get_voice_messenger().handle_mcp_call(args)
            self._record_step(
                name,
                "ok" if res.get("ok") else "error",
                object_type="voice_messenger",
                object_id=str(args.get("action", "")),
            )
            return res

        if name == "kordel_roundtable":
            mid = str(args.get("matter_id") or "").strip()
            prompt = str(args.get("prompt") or "").strip()
            if not mid or not prompt:
                raise DomainRefusal("INVALID_ARGUMENT", "matter_id와 prompt가 필요합니다.")
            self._require_unlocked_matter(mid)
            from .brain import QuotaRelayOrchestrator

            orch = QuotaRelayOrchestrator(self.ledger)
            rt_res = orch.roundtable.run(
                mid,
                prompt,
                participants=args.get("participants"),
                chair=args.get("chair"),
                timeout=int(args.get("timeout_sec") or 60),
            )
            self._record_step(
                name,
                "ok" if rt_res.get("ok") else "error",
                object_type="roundtable",
                object_id=mid,
            )
            return rt_res

        if name == "kordel_media_lounge":
            lounge = KordelMediaLounge(self.ledger)
            lres = lounge.handle_mcp_call(args)
            self._record_step(
                name,
                "ok" if lres.get("ok") else "error",
                object_type="media_lounge",
                object_id=str(args.get("action") or "get_digest"),
            )
            return lres

        if name == "kordel_messenger_hub":
            mres = self._get_messenger_hub().handle_mcp_call(args)
            self._record_step(
                name,
                "ok" if mres.get("ok") else "error",
                object_type="messenger_hub",
                object_id=str(args.get("action") or "list_inbox"),
            )
            return mres

        raise DomainRefusal("INVALID_ARGUMENT", f"지원하지 않는 시스템콜: {name}")

    def handle_jsonrpc(self, msg: Any) -> dict[str, Any] | None:
        if not isinstance(msg, dict):
            return {"jsonrpc": "2.0", "id": None, "error": {"code": -32600, "message": "Invalid Request: expected JSON object"}}

        method = msg.get("method")
        req_id = msg.get("id")
        raw_params = msg.get("params")

        # Notifications have no id
        if req_id is None:
            return None

        if raw_params is None:
            params: dict[str, Any] = {}
        elif isinstance(raw_params, dict):
            params = raw_params
        else:
            return {
                "jsonrpc": "2.0",
                "id": req_id,
                "error": {"code": -32602, "message": "Invalid params: expected object"},
            }

        if method == "initialize":
            client_ver = str(params.get("protocolVersion", DEFAULT_PROTOCOL_VERSION))
            # 협상 가능한 표준 버전만 반환(임의 문자열 그대로 에코 금지!)
            negotiated = client_ver if client_ver in SUPPORTED_PROTOCOL_VERSIONS else SUPPORTED_PROTOCOL_VERSIONS[-1]
            self.protocol_version = negotiated
            return {
                "jsonrpc": "2.0",
                "id": req_id,
                "result": {
                    "protocolVersion": negotiated,
                    "capabilities": {"tools": {}},
                    "serverInfo": {"name": "sallim", "version": "0.2.0"},
                },
            }

        if method == "ping":
            return {"jsonrpc": "2.0", "id": req_id, "result": {}}

        if method == "tools/list":
            return {"jsonrpc": "2.0", "id": req_id, "result": {"tools": TOOL_DEFINITIONS}}

        if method == "tools/call":
            tname = params.get("name")
            targs = params.get("arguments")
            if not isinstance(tname, str) or not tname:
                return {"jsonrpc": "2.0", "id": req_id, "error": {"code": -32602, "message": "Missing tool name"}}
            if targs is None:
                targs = {}
            try:
                res = self.call_tool(tname, targs)
                mcp_images = res.pop("_mcp_images", None) if isinstance(res, dict) else None
                content_list: list[dict[str, Any]] = [{"type": "text", "text": json.dumps(res, ensure_ascii=False)}]
                if isinstance(mcp_images, list):
                    content_list.extend(mcp_images)
                result_obj: dict[str, Any] = {
                    "content": content_list,
                    "isError": False,
                }
                if self.protocol_version >= "2025-06-18":
                    result_obj["structuredContent"] = res
                return {"jsonrpc": "2.0", "id": req_id, "result": result_obj}
            except Exception as exc:
                refusal = classify_exception(exc, operation=tname)
                err_payload = refusal.to_dict()
                result_err: dict[str, Any] = {
                    "content": [{"type": "text", "text": json.dumps(err_payload, ensure_ascii=False)}],
                    "isError": True,
                }
                if self.protocol_version >= "2025-06-18":
                    result_err["structuredContent"] = err_payload
                return {"jsonrpc": "2.0", "id": req_id, "result": result_err}

        return {
            "jsonrpc": "2.0",
            "id": req_id,
            "error": {"code": -32601, "message": f"Method not found: {method}"},
        }


SCOPED_SERVE = True


def serve_stdio(db_path: str | Path) -> None:
    """밖으로 여는 MCP 창구. 건 하나에 묶고 비밀·잠긴 서랍은 보여 주지 않는다."""
    from kordel_brains.mcp_stdio import serve

    serve(db_path)


def serve_stdio_unscoped(db_path: str | Path) -> None:
    """장부 전체를 보여 주는 구형 창구(운영 경로 미사용)."""
    ledger = Ledger(db_path)
    dispatcher = SallimMCPDispatcher(ledger)
    stdin = sys.stdin.buffer
    stdout = sys.stdout.buffer

    def send(payload: dict[str, Any], use_content_length: bool) -> None:
        raw = json.dumps(payload, ensure_ascii=False, separators=(",", ":")).encode("utf-8")
        if use_content_length:
            header = f"Content-Length: {len(raw)}\r\n\r\n".encode("ascii")
            stdout.write(header + raw)
        else:
            stdout.write(raw + b"\n")
        stdout.flush()

    while True:
        line = stdin.readline()
        if not line:
            break
        stripped = line.strip()
        if not stripped:
            continue

        use_cl = False
        if stripped.lower().startswith(b"content-length:"):
            use_cl = True
            try:
                length = int(stripped.split(b":", 1)[1].strip())
            except ValueError:
                send({"jsonrpc": "2.0", "id": None, "error": {"code": -32700, "message": "Invalid Content-Length"}}, True)
                continue
            while True:
                hdr = stdin.readline()
                if not hdr or hdr in (b"\r\n", b"\n"):
                    break
            body = stdin.read(length)
        else:
            body = stripped

        try:
            msg = json.loads(body.decode("utf-8"))
        except Exception:
            send({"jsonrpc": "2.0", "id": None, "error": {"code": -32700, "message": "Parse error"}}, use_cl)
            continue

        resp = dispatcher.handle_jsonrpc(msg)
        if resp is not None:
            send(resp, use_cl)
