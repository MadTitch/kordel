"""M3 아이폰 QR 페어링 & 이중 리스너 격리 모바일 동반 서버 (MobileCompanionServer).

보안 아키텍처 (이중 리스너 격리 · CVE-2026-25253 100% 차단):
  - Mac 로컬 제어 평면(127.0.0.1)은 절대 외부 네트워크에 열지 않음.
  - 사용자가 QR 연결을 켤 때만 별도 포트에 화이트리스트 전용 MobileCompanionServer를 기동.
  - 180초 유효 1회용 256비트 pair_code -> 스캔 시 원자적 즉시 소모(2회차 401) ->
    paired_device 테이블에 토큰 SHA-256 해시만 기록 + HttpOnly; SameSite=Strict; Path=/m 쿠키 발급 + 303 /m 리다이렉트.
  - 모든 /m/api/* 미인증 401, 해지(revoke) 즉시 401, CORS 헤더 0개, POST CSRF 헤더 + Origin 검증.
  - 모바일 리스너에서는 /api/seal, /api/approve, /api/ingest, /api/export (및 /m/api/* 대응 경로) 원천 금지(403 mobile_seal_forbidden).
  - 외부 발송은 오직 '맥으로 도장 요청 보내기'(/m/api/effect/request_seal)와 '보류/취소'만 허용.
"""

from __future__ import annotations

import base64
import hashlib
import hmac
import html
import json
import os
import queue
import re
import secrets
import socket
import subprocess
import tempfile
import threading
import time
import urllib.parse
from http import HTTPStatus
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any, Callable

from .errors import DomainRefusal
from .jobs import BrainJobManager, parse_natural_voice_edit
from .ledger import Ledger, now_ts
from .native import native_qr_svg, native_stt, native_tts
from .recipe import PINNABLE_RECIPE_PATHS, run_schedule_tuition_recipe
from .search import search_blocks
from .voice_messenger import KordelVoiceMessengerRelay, VoiceMessengerRefusal

PAIRED_DEVICE_SCHEMA = """
CREATE TABLE IF NOT EXISTS paired_device (
    id TEXT PRIMARY KEY,
    label TEXT NOT NULL,
    token_hash TEXT NOT NULL,
    csrf_secret TEXT NOT NULL,
    created_at INTEGER NOT NULL,
    last_seen_at INTEGER NOT NULL,
    revoked_at INTEGER
) STRICT;
"""

MOBILE_CSP = (
    "default-src 'self'; "
    "script-src 'self' 'unsafe-inline'; "
    "style-src 'self' 'unsafe-inline'; "
    "media-src 'self' blob:; "
    "img-src 'self' data:; "
    "frame-ancestors 'none'; "
    "base-uri 'none'; "
    "form-action 'self'"
)

FORBIDDEN_MOBILE_PATHS = frozenset(
    {
        "/api/seal",
        "/api/approve",
        "/api/approval",
        "/api/effect/approve",
        "/api/ingest",
        "/api/export",
        "/m/api/seal",
        "/m/api/approve",
        "/m/api/approval",
        "/m/api/effect/approve",
        "/m/api/ingest",
        "/m/api/export",
    }
)


def ensure_paired_device_table(ledger: Ledger) -> None:
    """stage2-core 병합 전 단독 실행에서도 paired_device 테이블을 보장한다."""
    with ledger.connect() as conn:
        conn.executescript(PAIRED_DEVICE_SCHEMA)
        conn.commit()


def answer_ask_compat(ledger: Ledger, ask_id: str, answer: str) -> dict[str, Any]:
    """stage2-core의 ledger.answer_ask가 있으면 호출하고, 없으면 호환 경로로 안전하게 기록한다."""
    if hasattr(ledger, "answer_ask"):
        return ledger.answer_ask(ask_id, answer)  # type: ignore[attr-defined]
    ans = (answer or "").strip()
    if not ans:
        raise ValueError("answer cannot be empty")
    with ledger.connect() as conn:
        row = conn.execute("SELECT * FROM ask WHERE id = ?", (ask_id,)).fetchone()
        if row is None:
            raise KeyError(f"ask not found: {ask_id}")
        conn.execute("UPDATE ask SET state = 'answered', answer = ? WHERE id = ?", (ans, ask_id))
        conn.commit()
    ledger.append_event("owner", "input", "ask_answer", row["matter_id"], {"ask_id": ask_id, "answer": ans[:200]})
    with ledger.connect() as conn:
        updated = conn.execute("SELECT * FROM ask WHERE id = ?", (ask_id,)).fetchone()
    d = dict(updated)
    d["options"] = json.loads(d["options_json"])
    return d


def detect_lan_ip() -> str:
    """외부 패킷을 보내지 않고 로컬 Wi-Fi/LAN IPv4 주소를 감지한다."""
    try:
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
            s.connect(("192.0.2.1", 80))
            ip = s.getsockname()[0]
            if ip and not ip.startswith("127."):
                return ip
    except OSError:
        pass
    try:
        out = subprocess.check_output(["ipconfig", "getifaddr", "en0"], text=True, stderr=subprocess.DEVNULL, timeout=2).strip()
        if out:
            return out
    except Exception:
        pass
    return "127.0.0.1"


def detect_bonjour_host() -> str:
    try:
        name = subprocess.check_output(["scutil", "--get", "LocalHostName"], text=True, stderr=subprocess.DEVNULL, timeout=2).strip()
        if name:
            return f"{name}.local"
    except Exception:
        pass
    return "localhost"


def _token_sha256(token: str) -> str:
    return hashlib.sha256(token.encode("utf-8")).hexdigest()


def _render_mobile_pwa_html(csrf_secret: str, device_id: str, matter_id: str) -> str:
    safe_csrf = json.dumps(csrf_secret)
    safe_dev = json.dumps(device_id)
    safe_mid = json.dumps(matter_id)
    return f"""<!doctype html>
<html lang="ko">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1,viewport-fit=cover">
<meta name="apple-mobile-web-app-capable" content="yes">
<meta name="apple-mobile-web-app-status-bar-style" content="default">
<meta name="theme-color" content="#F5F5F3">
<link rel="manifest" href="/m/manifest.webmanifest">
<title>Kordel Companion · 한 장</title>
<style>
:root{{
  --bg-canvas:#F5F5F3;
  --bg-sheet:#FFFFFF;
  --bg-subtle:#EFEEEA;
  --ink-primary:#18181B;
  --ink-secondary:#57534E;
  --border-hairline:#E5E4DF;
  --accent-action:#1D4ED8;
  --accent-action-hover:#1E40AF;
  --accent-safe:#15803D;
  --accent-safe-bg:#F0FDF4;
  --accent-warn:#B91C1C;
  --accent-warn-bg:#FEF2F2;
  --accent-amber-bg:#FFFBEB;
  --font-sans:-apple-system,BlinkMacSystemFont,"SF Pro Text","Apple SD Gothic Neo","Pretendard","Noto Sans KR",sans-serif;
  --radius-md:12px;
  --radius-sm:8px;
}}
*{{box-sizing:border-box;-webkit-tap-highlight-color:transparent}}
html,body{{
  margin:0;
  padding:0;
  overflow-x:clip;
  background:var(--bg-canvas);
  color:var(--ink-primary);
  font:15px/1.55 var(--font-sans);
  font-variant-numeric:tabular-nums;
  word-break:keep-all;
  -webkit-font-smoothing:antialiased;
}}
.topbar{{
  position:sticky;
  top:0;
  z-index:20;
  min-height:54px;
  padding:8px 14px;
  background:var(--bg-sheet);
  border-bottom:1px solid var(--border-hairline);
}}
.topbar-inner{{
  max-width:460px;
  margin:0 auto;
  display:flex;
  align-items:center;
  justify-content:space-between;
  gap:8px;
}}
.topbar select{{
  max-width:210px;
  min-width:0;
  font:inherit;
  font-size:14px;
  font-weight:600;
  padding:6px 10px;
  border:1px solid var(--border-hairline);
  border-radius:var(--radius-sm);
  background:var(--bg-canvas);
  color:var(--ink-primary);
}}
.top-right{{display:flex;align-items:center;gap:6px;font-size:12px;color:var(--ink-secondary)}}
.tag{{
  display:inline-flex;
  align-items:center;
  gap:4px;
  padding:3px 8px;
  border-radius:999px;
  background:var(--bg-subtle);
  color:var(--ink-secondary);
  font-size:12px;
  font-weight:500;
}}
.tag.ok{{background:var(--accent-safe-bg);color:var(--accent-safe)}}
.tag.warn{{background:var(--accent-warn-bg);color:var(--accent-warn)}}
main{{max-width:460px;margin:0 auto;padding:12px 14px 142px}}
.sheet-group{{
  background:var(--bg-sheet);
  border:1px solid var(--border-hairline);
  border-radius:var(--radius-md);
  overflow:hidden;
  margin-bottom:12px;
}}
.sheet-section{{padding:14px 15px}}
.sheet-section+.sheet-section{{border-top:1px solid var(--border-hairline)}}
.sec-head{{
  margin:0 0 8px;
  font-size:14px;
  font-weight:600;
  letter-spacing:-0.01em;
  display:flex;
  justify-content:space-between;
  align-items:center;
  gap:8px;
  text-wrap:balance;
}}
.meta{{font-size:12px;color:var(--ink-secondary)}}
.body-text{{
  white-space:pre-wrap;
  background:var(--bg-canvas);
  padding:10px 12px;
  border-radius:var(--radius-sm);
  font-size:13px;
  line-height:1.58;
}}
.warn-box{{
  background:var(--accent-amber-bg);
  border:1px solid #FDE68A;
  padding:10px 12px;
  border-radius:var(--radius-sm);
  margin-top:10px;
  font-size:13px;
}}
.ask-section{{
  background:var(--bg-sheet);
  border:1px solid var(--accent-action);
  border-radius:var(--radius-md);
  padding:14px 15px;
  margin-bottom:12px;
}}
.btn{{
  display:inline-flex;
  align-items:center;
  justify-content:center;
  gap:5px;
  font:inherit;
  font-size:13px;
  font-weight:500;
  padding:7px 11px;
  border-radius:var(--radius-sm);
  border:1px solid var(--border-hairline);
  background:var(--bg-sheet);
  color:var(--ink-primary);
  cursor:pointer;
  touch-action:manipulation;
  transition:background-color .14s ease,border-color .14s ease,color .14s ease;
}}
.btn:hover:not(:disabled){{background:var(--bg-subtle)}}
.btn.primary{{background:var(--accent-action);color:var(--bg-sheet);border-color:var(--accent-action);font-weight:600}}
.btn.primary:hover:not(:disabled){{background:var(--accent-action-hover);border-color:var(--accent-action-hover)}}
.btn.ink{{background:var(--ink-primary);color:var(--bg-sheet);border-color:var(--ink-primary);font-weight:600}}
.btn.warn{{background:var(--accent-warn-bg);color:var(--accent-warn);border-color:#FECACA;font-weight:600}}
.btn:focus-visible,input:focus-visible,select:focus-visible{{outline:2px solid var(--accent-action);outline-offset:2px}}
.row{{display:flex;flex-wrap:wrap;gap:6px;margin-top:8px;align-items:center}}
.chip{{
  display:inline-block;
  padding:2px 8px;
  border-radius:999px;
  background:var(--accent-safe-bg);
  color:var(--accent-safe);
  font-size:12px;
  cursor:pointer;
  margin:2px;
}}
.table-wrap{{overflow-x:auto}}
table{{width:100%;border-collapse:collapse;font-size:12px;margin-top:6px}}
th,td{{border-bottom:1px solid var(--border-hairline);padding:7px 6px;text-align:left}}
th{{color:var(--ink-secondary);font-weight:600}}
.item-row{{padding:10px 0}}
.item-row+.item-row{{border-top:1px solid var(--border-hairline)}}
.job-strip{{
  background:var(--accent-safe-bg);
  border:1px solid #BBF7D0;
  border-radius:var(--radius-md);
  padding:11px 13px;
  margin-bottom:12px;
  font-size:13px;
}}
.job-log{{font-size:12px;color:var(--ink-secondary);margin-top:4px;max-height:90px;overflow:auto}}
.dock{{
  position:fixed;
  left:0;
  right:0;
  bottom:0;
  z-index:30;
  background:var(--bg-sheet);
  border-top:1px solid var(--border-hairline);
  padding:9px 12px calc(10px + env(safe-area-inset-bottom));
}}
.dock-inner{{max-width:460px;margin:0 auto;display:flex;flex-direction:column;gap:7px}}
.dock-row{{display:flex;gap:6px;align-items:center}}
.dock input[type="text"]{{
  flex:1;
  min-width:0;
  padding:9px 12px;
  border:1px solid var(--border-hairline);
  border-radius:var(--radius-sm);
  font:inherit;
  font-size:14px;
  background:var(--bg-canvas);
  color:var(--ink-primary);
}}
.sheet-backdrop{{
  position:fixed;
  inset:0;
  background:rgba(24,24,27,.42);
  z-index:50;
  display:none;
  align-items:flex-end;
  justify-content:center;
}}
.sheet-backdrop.open{{display:flex}}
.sheet{{
  width:100%;
  max-width:460px;
  max-height:74vh;
  overflow:auto;
  overscroll-behavior:contain;
  background:var(--bg-sheet);
  border-radius:16px 16px 0 0;
  padding:16px 16px calc(18px + env(safe-area-inset-bottom));
}}
@media(prefers-reduced-motion:reduce){{
  *{{transition:none!important;animation:none!important}}
}}
</style>
</head>
<body>
<header class="topbar">
  <div class="topbar-inner">
    <select id="matterSelect" aria-label="작업 선택"></select>
    <div class="top-right">
      <span id="connPill" class="tag ok" aria-live="polite">연결됨</span>
      <button class="btn" id="btnAutoTts" aria-label="음성 읽기 전환" style="padding:5px 9px;font-size:12px">
        <svg width="14" height="14" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.5" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><polygon points="11 5 6 9 2 9 2 15 6 15 11 19 11 5"/><path d="M15.54 8.46a5 5 0 0 1 0 7.07"/></svg>
        <span id="autoTtsLabel">읽기 끔</span>
      </button>
    </div>
  </div>
</header>

<main>
  <div id="offlineBanner" class="warn-box" style="display:none;margin-bottom:12px">오프라인 상태입니다. 수정한 내용은 대기열에 보관되며 재연결 시 자동 병합됩니다.</div>
  <div id="jobStrip" class="job-strip" style="display:none" aria-live="polite"></div>
  <div id="asksBox"></div>

  <div class="sheet-group">
    <section class="sheet-section">
      <h2 class="sec-head">오늘 요약 <button class="btn" id="btnRefresh" style="padding:4px 9px;font-size:12px">새로고침</button></h2>
      <div id="todayBox" class="body-text">불러오는 중…</div>
      <div id="unseenBox"></div>
    </section>

    <section class="sheet-section" id="voiceMessengerSection">
      <h2 class="sec-head">백그라운드 음성 메신저 <span class="tag" id="vmModeBadge">발신자 안내</span></h2>
      <div id="vmSummaryBox" class="meta">화면을 보지 않고 카톡·슬랙·텔레그램 메시지를 음성으로 듣고 말한 그대로 답장합니다.</div>
    </section>
  </div>

  <div class="sheet-group" id="browseCard" style="display:none">
    <section class="sheet-section">
      <h2 class="sec-head">웹 조회 보고 <span class="meta">웹 조회 참고</span></h2>
      <div id="browseBox"></div>
    </section>
  </div>

  <div class="sheet-group" id="tablesCard" style="display:none">
    <section class="sheet-section">
      <h2 class="sec-head">정리 표 · 산출물</h2>
      <div id="tablesBox"></div>
    </section>
  </div>

  <div class="sheet-group">
    <section class="sheet-section">
      <h2 class="sec-head">대화 기록</h2>
      <div id="chatBox"><span class="meta">아직 대화가 없습니다. 아래 입력창에서 말하거나 한 줄 입력해 보세요.</span></div>
    </section>

    <section class="sheet-section">
      <h2 class="sec-head">도장 확인 대기 <span class="meta">맥 본체 전용 승인</span></h2>
      <div id="effectsBox"><span class="meta">대기 중인 외부 발송이 없습니다.</span></div>
    </section>
  </div>
</main>

<div class="dock">
  <div class="dock-inner">
    <div class="dock-row">
      <button class="btn" id="btnMic" aria-label="음성 입력" title="음성 입력">
        <svg id="micIcon" width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.5" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="M12 2a3 3 0 0 0-3 3v7a3 3 0 0 0 6 0V5a3 3 0 0 0-3-3z"/><path d="M19 10v2a7 7 0 0 1-14 0v-2"/><line x1="12" y1="19" x2="12" y2="22"/></svg>
      </button>
      <input id="audioFileInput" type="file" accept="audio/*" style="display:none">
      <input id="promptInput" type="text" autocomplete="off" aria-label="명령 또는 메모 입력" placeholder="말하거나 한 줄 입력… (예: 출장 메모를 오후 2시 출발로 바꿔 줘)">
      <button class="btn primary" id="btnSend">전송</button>
    </div>
    <div class="dock-row" style="justify-content:space-between">
      <div style="display:flex;gap:6px">
        <button class="btn" id="btnVoiceEdit">말 버퍼 담기</button>
        <button class="btn ink" id="btnKnot">반영하기</button>
      </div>
      <span class="meta" id="turnBadge">버퍼 0건</span>
    </div>
  </div>
</div>

<div class="sheet-backdrop" id="sourceSheet">
  <div class="sheet">
    <h2 class="sec-head">
      <span>출처 원문 확인</span>
      <button class="btn" id="btnCloseSheet" style="padding:4px 10px">닫기</button>
    </h2>
    <div id="sourceSheetBody" class="body-text"></div>
  </div>
</div>

<div class="sheet-backdrop" id="shotLightbox">
  <div class="sheet" style="max-width:96vw">
    <h2 class="sec-head">
      <span id="shotLightboxTitle">증거 스크린샷</span>
      <button class="btn" id="btnCloseShotLightbox" style="padding:4px 10px">닫기</button>
    </h2>
    <img id="shotLightboxImg" src="" alt="증거 스크린샷 확대" style="width:100%;height:auto;border-radius:8px;border:1px solid var(--border-hairline)">
  </div>
</div>

<script>
"use strict";
const CSRF = {safe_csrf};
const DEVICE_ID = {safe_dev};
let CURRENT_MATTER = {safe_mid};
let STATE = null;
let AUTO_TTS = false;
let ACTIVE_SSE = null;
let ACTIVE_JOB_ID = null;
let MEDIA_REC = null;
let REC_CHUNKS = [];
let CURRENT_AUDIO = null;
const OFFLINE_KEY = "sallim_mobile_offline_queue_v1";

function esc(s) {{
  return String(s ?? "").replace(/[&<>"']/g, c => ({{ "&":"&amp;","<":"&lt;",">":"&gt;",'"':"&quot;","'":"&#39;" }}[c]));
}}

async function mApi(path, opts = {{}}) {{
  const headers = Object.assign({{ "X-Kordel-Mobile-CSRF": CSRF, "X-Sallim-Mobile-CSRF": CSRF }}, opts.headers || {{}});
  if (opts.body && typeof opts.body !== "string" && !(opts.body instanceof Blob) && !(opts.body instanceof ArrayBuffer)) {{
    headers["Content-Type"] = "application/json";
    opts.body = JSON.stringify(opts.body);
  }}
  const res = await fetch(path, Object.assign({{ credentials: "same-origin" }}, opts, {{ headers }}));
  if (res.status === 401) {{
    document.getElementById("connPill").className = "tag warn";
    document.getElementById("connPill").textContent = "연결 끊김";
    throw new Error("인증이 만료되었거나 맥에서 연결이 해지되었습니다.");
  }}
  const ct = res.headers.get("Content-Type") || "";
  if (ct.includes("application/json")) {{
    const data = await res.json();
    if (!res.ok) throw new Error(data.error || ("HTTP " + res.status));
    return data;
  }}
  if (!res.ok) throw new Error("HTTP " + res.status);
  return res;
}}

function loadOfflineQueue() {{
  try {{ return JSON.parse(localStorage.getItem(OFFLINE_KEY) || "[]"); }} catch (_) {{ return []; }}
}}
function saveOfflineQueue(q) {{
  try {{ localStorage.setItem(OFFLINE_KEY, JSON.stringify(q)); }} catch (_) {{}}
}}
async function flushOfflineQueue() {{
  const q = loadOfflineQueue();
  if (!q.length || !navigator.onLine) return;
  try {{
    await mApi("/m/api/offline-patch", {{ method: "POST", body: {{ patches: q }} }});
    saveOfflineQueue([]);
    await refresh();
  }} catch (_) {{}}
}}

async function speakText(text) {{
  if (!text) return;
  try {{
    if (CURRENT_AUDIO) {{ CURRENT_AUDIO.pause(); CURRENT_AUDIO = null; }}
    const res = await mApi("/m/api/voice/tts", {{ method: "POST", body: {{ text: text.slice(0, 350) }} }});
    const blob = await res.blob();
    const url = URL.createObjectURL(blob);
    CURRENT_AUDIO = new Audio(url);
    await CURRENT_AUDIO.play();
  }} catch (_) {{
    if (window.speechSynthesis) {{
      const u = new SpeechSynthesisUtterance(text.slice(0, 350));
      u.lang = "ko-KR";
      window.speechSynthesis.speak(u);
    }}
  }}
}}

async function openSource(params) {{
  const qs = new URLSearchParams(params).toString();
  const data = await mApi("/m/api/open?" + qs);
  const b = data.block || (data.blocks && data.blocks[0]);
  document.getElementById("sourceSheetBody").textContent = b
    ? `파일: ${{b.path || "-"}}\\n위치: ${{b.anchor || "-"}}\\nSHA-256: ${{b.sha256 || "-"}}\\n\\n${{b.text || ""}}`
    : JSON.stringify(data, null, 2);
  document.getElementById("sourceSheet").classList.add("open");
}}
document.getElementById("btnCloseSheet").onclick = () => document.getElementById("sourceSheet").classList.remove("open");
function openShotLightbox(src, title) {{
  const box = document.getElementById("shotLightbox");
  const img = document.getElementById("shotLightboxImg");
  const ttl = document.getElementById("shotLightboxTitle");
  if (!box || !img) return;
  img.src = src || "";
  if (ttl) ttl.textContent = title || "증거 스크린샷";
  box.classList.add("open");
}}
document.getElementById("btnCloseShotLightbox").onclick = () => document.getElementById("shotLightbox").classList.remove("open");
document.getElementById("shotLightbox").onclick = e => {{ if (e.target.id === "shotLightbox") e.target.classList.remove("open"); }};

async function refresh() {{
  try {{
    STATE = await mApi("/m/api/state?matter_id=" + encodeURIComponent(CURRENT_MATTER));
    document.getElementById("offlineBanner").style.display = "none";
    document.getElementById("connPill").className = "tag ok";
    document.getElementById("connPill").textContent = STATE.chain.ok ? "장부 정상" : "장부 확인 필요";
  }} catch (e) {{
    if (!navigator.onLine) document.getElementById("offlineBanner").style.display = "block";
    return;
  }}

  const ms = document.getElementById("matterSelect");
  const matters = STATE.matters || [];
  ms.innerHTML = matters.map(m => `<option value="${{esc(m.id)}}" ${{m.id === STATE.matter_id ? "selected" : ""}}>${{esc(m.title)}}</option>`).join("");
  CURRENT_MATTER = STATE.matter_id;

  const view = STATE.latest_view;
  document.getElementById("todayBox").textContent = view ? view.rendered : "아직 생성된 오늘 요약이 없습니다.";

  const unseen = STATE.unseen_ops || [];
  document.getElementById("unseenBox").innerHTML = unseen.length
    ? `<div class="warn-box">말로 수정한 항목 ${{unseen.length}}건의 확인이 필요합니다.<div class="row"><button class="btn primary" id="btnConfirmSeen">확인 완료</button></div></div>`
    : "";
  const seenBtn = document.getElementById("btnConfirmSeen");
  if (seenBtn) seenBtn.onclick = async () => {{
    await mApi("/m/api/seen", {{ method: "POST", body: {{ matter_id: CURRENT_MATTER }} }});
    await refresh();
  }};

  // voice messenger summary
  const vm = STATE.voice_messenger;
  if (vm && vm.policy) {{
    const modeMap = {{ off: "꺼짐", announce_sender: "발신자 안내", read_aloud: "바로 읽기" }};
    document.getElementById("vmModeBadge").textContent = modeMap[vm.policy.read_mode] || vm.policy.read_mode;
    const msgs = vm.recent_messages || [];
    const last = msgs[msgs.length - 1];
    document.getElementById("vmSummaryBox").innerHTML = last
      ? `<div style="font-size:13px;color:var(--ink-primary)"><b>${{esc(last.sender)}}</b> <span class="meta">(${{esc(last.channel)}})</span></div><div class="meta" style="margin-top:2px">${{esc(last.text)}}</div>`
      : `화면을 보지 않고 카톡·슬랙·텔레그램 메시지를 음성으로 듣고 말한 그대로 답장합니다.`;
  }}

  // asks
  const asks = STATE.asks || [];
  document.getElementById("asksBox").innerHTML = asks.map(a => `
    <div class="ask-section">
      <h2 class="sec-head"><span>확인 요청</span><span class="meta">${{esc(a.about)}}</span></h2>
      <div style="font-size:14px">${{esc(a.question)}}</div>
      <div class="row">
        ${{(a.options || []).map(opt => `<button class="btn primary ask-opt" data-ask="${{esc(a.id)}}" data-val="${{esc(opt)}}">${{esc(opt)}}</button>`).join("")}}
      </div>
    </div>`).join("");
  document.querySelectorAll(".ask-opt").forEach(btn => {{
    btn.onclick = async () => {{
      const res = await mApi("/m/api/asks/" + encodeURIComponent(btn.dataset.ask) + "/answer", {{
        method: "POST",
        body: {{ answer: btn.dataset.val, auto_resume: true, matter_id: CURRENT_MATTER }}
      }});
      if (res.resume_job_id) watchJob(res.resume_job_id);
      await refresh();
    }};
  }});

  // browse reports
  const bReps = STATE.browse_reports || [];
  const bCard = document.getElementById("browseCard");
  if (bReps.length) {{
    bCard.style.display = "block";
    document.getElementById("browseBox").innerHTML = bReps.slice(0, 5).map(r => `
      <div class="item-row">
        <div style="display:flex;justify-content:space-between;align-items:center;gap:6px">
          <b>${{esc(r.title || r.goal || "웹 조회 결과")}}</b>
          <span class="tag">웹 조회 참고</span>
        </div>
        <div class="meta" style="word-break:break-all;margin-top:2px">${{esc(r.final_url || r.start_url)}}</div>
        ${{r.summary_text ? `<div class="body-text" style="margin-top:6px">${{esc(r.summary_text.slice(0, 220))}}</div>` : ""}}
        ${{r.screenshot_url ? `<img class="m-bshot-thumb" src="${{esc(r.screenshot_url)}}" data-shot-src="${{esc(r.screenshot_url)}}" data-shot-title="${{esc(r.title || r.final_url || '증거 스크린샷')}}" alt="웹 조회 증거 스크린샷" style="width:100%;max-height:180px;object-fit:cover;object-position:top;border-radius:8px;border:1px solid var(--border-hairline);margin-top:6px;cursor:pointer">` : ""}}
      </div>`).join("");
    document.querySelectorAll(".m-bshot-thumb").forEach(img => {{
      img.onclick = () => openShotLightbox(img.dataset.shotSrc || img.src, img.dataset.shotTitle || "증거 스크린샷");
    }});
  }} else {{
    bCard.style.display = "none";
  }}

  // table artifacts
  const tables = (STATE.artifacts || []).filter(a => a.kind === "table");
  const tCard = document.getElementById("tablesCard");
  if (tables.length) {{
    tCard.style.display = "block";
    document.getElementById("tablesBox").innerHTML = tables.map(t => {{
      try {{
        const spec = JSON.parse(t.content || "{{}}");
        const cols = spec.columns || [];
        const rows = spec.rows || [];
        return `<div class="item-row"><b>${{esc(t.title)}}</b><div class="table-wrap"><table><thead><tr>${{cols.map(c => `<th>${{esc(c)}}</th>`).join("")}}<th>출처</th></tr></thead><tbody>${{rows.map(r => `<tr>${{(r.cells || []).map(c => `<td>${{esc(c)}}</td>`).join("")}}<td>${{r.source_blob_id ? `<span class="chip src-chip" data-blob="${{esc(r.source_blob_id)}}">${{esc(r.anchor || "원문")}}</span>` : "-"}}</td></tr>`).join("")}}</tbody></table></div></div>`;
      }} catch (_) {{
        return `<div class="item-row"><b>${{esc(t.title)}}</b><div class="body-text">${{esc(t.content)}}</div></div>`;
      }}
    }}).join("");
    document.querySelectorAll(".src-chip").forEach(ch => {{
      ch.onclick = () => openSource({{ blob_id: ch.dataset.blob }});
    }});
  }} else {{
    tCard.style.display = "none";
  }}

  // chat jobs
  const jobs = STATE.jobs || [];
  document.getElementById("chatBox").innerHTML = jobs.length
    ? jobs.slice(0, 6).map(j => `<div class="item-row"><div class="meta"><b>요청</b> ${{esc(j.prompt)}}</div><div class="body-text" style="margin-top:6px">${{esc(j.output_text || j.error || "진행 중…")}}</div></div>`).join("")
    : `<span class="meta">아직 대화가 없습니다.</span>`;

  // effects (strictly read + request_seal + cancel only!)
  const effects = STATE.effects || [];
  const stateMap = {{ draft: "도장 확인 대기", approved: "승인됨", executed: "전송 완료", cancelled: "취소됨" }};
  document.getElementById("effectsBox").innerHTML = effects.length
    ? effects.map(e => `
      <div class="item-row">
        <div style="display:flex;justify-content:space-between;align-items:center;gap:6px">
          <b>${{esc(e.purpose)}}</b>
          <span class="tag">${{esc(stateMap[e.state] || e.state)}}</span>
        </div>
        <div class="body-text" style="margin-top:6px">${{esc(e.body)}}</div>
        ${{e.state === "draft" ? `<div class="row">
          <button class="btn primary req-seal" data-eid="${{esc(e.id)}}">맥으로 도장 요청 보내기</button>
          <button class="btn warn cancel-eff" data-eid="${{esc(e.id)}}">취소</button>
        </div>` : ""}}
      </div>`).join("")
    : `<span class="meta">대기 중인 외부 발송이 없습니다.</span>`;

  document.querySelectorAll(".req-seal").forEach(b => {{
    b.onclick = async () => {{
      await mApi("/m/api/effect/request_seal", {{ method: "POST", body: {{ effect_id: b.dataset.eid, matter_id: CURRENT_MATTER }} }});
      alert("맥 Kordel.app으로 도장 확인 요청을 보냈습니다. 맥에서 확인 후 도장을 승인해 주세요.");
      await refresh();
    }};
  }});
  document.querySelectorAll(".cancel-eff").forEach(b => {{
    b.onclick = async () => {{
      await mApi("/m/api/effect/cancel", {{ method: "POST", body: {{ effect_id: b.dataset.eid, matter_id: CURRENT_MATTER }} }});
      await refresh();
    }};
  }});

  document.getElementById("turnBadge").textContent = "버퍼 " + (STATE.open_turns || []).length + "건";
}}

function watchJob(jobId) {{
  if (ACTIVE_SSE) {{ ACTIVE_SSE.close(); ACTIVE_SSE = null; }}
  ACTIVE_JOB_ID = jobId;
  const strip = document.getElementById("jobStrip");
  strip.style.display = "block";
  strip.innerHTML = `<div style="display:flex;justify-content:space-between;align-items:center"><b>작업 진행 중…</b><button class="btn warn" id="btnCancelJob" style="padding:3px 8px;font-size:12px">취소</button></div><div class="job-log" id="jobLog">연결 중…</div>`;
  document.getElementById("btnCancelJob").onclick = async () => {{
    await mApi("/m/api/jobs/" + encodeURIComponent(jobId) + "/cancel", {{ method: "POST", body: {{}} }});
  }};
  const es = new EventSource("/m/api/jobs/" + encodeURIComponent(jobId) + "/events");
  ACTIVE_SSE = es;
  const logEl = document.getElementById("jobLog");
  const append = msg => {{ const d = document.createElement("div"); d.textContent = msg; logEl.appendChild(d); }};
  ["job_started","tool_call","tool_result","relay_handoff","ask_created","artifact_created","job_completed","job_error","job_cancelled"].forEach(ev => {{
    es.addEventListener(ev, e => {{
      const p = JSON.parse(e.data);
      if (ev === "tool_call") append("도구 실행: " + (p.tool || "") + " " + (p.summary || ""));
      else if (ev === "relay_handoff") append("두뇌 전환: " + p.from_model + " → " + p.to_model);
      else if (ev === "job_completed") {{
        append("완료 (" + (p.model_label || "") + ")");
        es.close(); ACTIVE_SSE = null;
        if (AUTO_TTS && p.output_text) speakText(p.output_text);
        refresh();
      }} else if (ev === "job_error" || ev === "job_cancelled") {{
        append("중단: " + (p.error || p.reason || ev));
        es.close(); ACTIVE_SSE = null;
        refresh();
      }}
    }});
  }});
}}

document.getElementById("matterSelect").onchange = e => {{ CURRENT_MATTER = e.target.value; refresh(); }};
document.getElementById("btnRefresh").onclick = refresh;
document.getElementById("btnAutoTts").onclick = () => {{
  AUTO_TTS = !AUTO_TTS;
  document.getElementById("autoTtsLabel").textContent = AUTO_TTS ? "읽기 켬" : "읽기 끔";
}};

async function submitPrompt() {{
  const input = document.getElementById("promptInput");
  const text = input.value.trim();
  if (!text) return;
  input.value = "";
  const res = await mApi("/m/api/ask", {{ method: "POST", body: {{ matter_id: CURRENT_MATTER, prompt: text, mode: "auto" }} }});
  watchJob(res.job_id);
}}
document.getElementById("btnSend").onclick = submitPrompt;
document.getElementById("promptInput").addEventListener("keydown", e => {{ if (e.key === "Enter") submitPrompt(); }});

document.getElementById("btnVoiceEdit").onclick = async () => {{
  const input = document.getElementById("promptInput");
  const text = input.value.trim();
  if (!text) return;
  input.value = "";
  if (!navigator.onLine) {{
    const q = loadOfflineQueue();
    q.push({{ device_seq: Date.now(), matter_id: CURRENT_MATTER, artifact_id: "art:notice:" + CURRENT_MATTER, path: "안내문구", base_val: null, new_val: text, voice: "live" }});
    saveOfflineQueue(q);
    document.getElementById("offlineBanner").style.display = "block";
    return;
  }}
  await mApi("/m/api/turn", {{ method: "POST", body: {{ matter_id: CURRENT_MATTER, text, mode: "natural" }} }});
  await refresh();
}};

document.getElementById("btnKnot").onclick = async () => {{
  await mApi("/m/api/knot", {{ method: "POST", body: {{ matter_id: CURRENT_MATTER, seen_on_screen: false }} }});
  await refresh();
}};

document.getElementById("btnMic").onclick = async () => {{
  if (navigator.mediaDevices && navigator.mediaDevices.getUserMedia && window.MediaRecorder) {{
    if (MEDIA_REC && MEDIA_REC.state === "recording") {{
      MEDIA_REC.stop();
      return;
    }}
    try {{
      const stream = await navigator.mediaDevices.getUserMedia({{ audio: true }});
      REC_CHUNKS = [];
      MEDIA_REC = new MediaRecorder(stream);
      MEDIA_REC.ondataavailable = e => {{ if (e.data.size) REC_CHUNKS.push(e.data); }};
      MEDIA_REC.onstop = async () => {{
        stream.getTracks().forEach(t => t.stop());
        const blob = new Blob(REC_CHUNKS, {{ type: MEDIA_REC.mimeType || "audio/mp4" }});
        const res = await mApi("/m/api/voice/stt", {{ method: "POST", headers: {{ "Content-Type": blob.type || "audio/mp4" }}, body: blob }});
        if (res.text) document.getElementById("promptInput").value = res.text;
      }};
      MEDIA_REC.start();
      return;
    }} catch (_) {{}}
  }}
  document.getElementById("audioFileInput").click();
}};

document.getElementById("audioFileInput").onchange = async e => {{
  const f = e.target.files && e.target.files[0];
  if (!f) return;
  const res = await mApi("/m/api/voice/stt", {{ method: "POST", headers: {{ "Content-Type": f.type || "audio/mp4" }}, body: f }});
  if (res.text) document.getElementById("promptInput").value = res.text;
  e.target.value = "";
}};

window.addEventListener("online", flushOfflineQueue);
flushOfflineQueue();
refresh();
</script>
</body>
</html>
"""


class MobileCompanionServer:
    """M3 아이폰 전용 화이트리스트 이중 리스너 서버 (기본 OFF, QR 페어링 시 기동)."""

    def __init__(
        self,
        ledger: Ledger,
        jobs: BrainJobManager,
        *,
        matter_id: str = "m:default",
        bind_host: str = "0.0.0.0",
        port: int = 0,
        advertise_host: str | None = None,
        on_seal_request: Callable[[dict[str, Any]], None] | None = None,
        voice_channel: Any = None,
        voice_messenger: KordelVoiceMessengerRelay | None = None,
    ) -> None:
        self.ledger = ledger
        self.jobs = jobs
        self.matter_id = matter_id
        self.bind_host = bind_host
        self.port = port
        self.advertise_host = advertise_host or (detect_lan_ip() if bind_host == "0.0.0.0" else bind_host)
        self.on_seal_request = on_seal_request
        self.voice_channel = voice_channel
        self.voice_messenger = voice_messenger

        self._lock = threading.Lock()
        self._pending_codes: dict[str, dict[str, Any]] = {}
        self._seal_requests: list[dict[str, Any]] = []
        self._httpd: ThreadingHTTPServer | None = None
        self._thread: threading.Thread | None = None

        ensure_paired_device_table(self.ledger)

    @property
    def is_running(self) -> bool:
        return self._httpd is not None

    @property
    def actual_port(self) -> int:
        assert self._httpd is not None
        return int(self._httpd.server_address[1])

    @property
    def base_url(self) -> str:
        return f"http://{self.advertise_host}:{self.actual_port}"

    def start(self) -> dict[str, Any]:
        if self._httpd is not None:
            return {"ok": True, "running": True, "base_url": self.base_url, "port": self.actual_port}
        self._httpd = ThreadingHTTPServer((self.bind_host, self.port), self._build_handler())
        self._thread = threading.Thread(target=self._httpd.serve_forever, name="sallim-mobile-server", daemon=True)
        self._thread.start()
        return {"ok": True, "running": True, "base_url": self.base_url, "port": self.actual_port}

    def stop(self) -> None:
        if self._httpd is not None:
            self._httpd.shutdown()
            self._httpd.server_close()
            self._httpd = None
        if self._thread is not None:
            self._thread.join(timeout=3)
            self._thread = None
        with self._lock:
            self._pending_codes.clear()

    def issue_pair_qr(self, *, label: str = "iPhone", ttl_seconds: int = 180) -> dict[str, Any]:
        """180초 유효 1회용 256비트 pair_code와 CoreImage QR SVG를 발급한다."""
        if not self.is_running:
            self.start()
        code = secrets.token_urlsafe(32)
        now = time.time()
        with self._lock:
            # 만료된 코드 정리
            expired = [k for k, v in self._pending_codes.items() if v["expires_at"] <= now]
            for k in expired:
                self._pending_codes.pop(k, None)
            self._pending_codes[code] = {
                "label": label,
                "created_at": now,
                "expires_at": now + ttl_seconds,
            }
        pair_url = f"{self.base_url}/m/pair?code={urllib.parse.quote(code)}"
        qr_res = native_qr_svg(pair_url)
        return {
            "ok": True,
            "pair_url": pair_url,
            "pair_code": code,
            "expires_in": ttl_seconds,
            "svg": qr_res.get("svg", ""),
            "lan_ip": self.advertise_host,
            "bonjour_host": detect_bonjour_host(),
            "port": self.actual_port,
        }

    def list_devices(self) -> list[dict[str, Any]]:
        ensure_paired_device_table(self.ledger)
        with self.ledger.connect() as conn:
            rows = conn.execute(
                "SELECT id, label, created_at, last_seen_at, revoked_at FROM paired_device ORDER BY created_at DESC"
            ).fetchall()
        return [dict(r) for r in rows]

    def list_seal_requests(self) -> list[dict[str, Any]]:
        with self._lock:
            return list(self._seal_requests)

    def revoke_device(self, device_id: str) -> dict[str, Any]:
        ensure_paired_device_table(self.ledger)
        now = now_ts()
        with self.ledger.connect() as conn:
            cur = conn.execute(
                "UPDATE paired_device SET revoked_at = ? WHERE id = ? AND revoked_at IS NULL",
                (now, device_id),
            )
            conn.commit()
            changed = cur.rowcount
        self.ledger.append_event("owner", "input", "mobile_device_revoked", None, {"device_id": device_id})
        return {"ok": True, "device_id": device_id, "revoked": changed}

    def revoke_all(self, *, stop_listener: bool = False) -> dict[str, Any]:
        ensure_paired_device_table(self.ledger)
        now = now_ts()
        with self._lock:
            self._pending_codes.clear()
        with self.ledger.connect() as conn:
            cur = conn.execute("UPDATE paired_device SET revoked_at = ? WHERE revoked_at IS NULL", (now,))
            conn.commit()
            count = cur.rowcount
        self.ledger.append_event("owner", "input", "mobile_revoke_all", None, {"count": count})
        if stop_listener:
            self.stop()
        return {"ok": True, "revoked_count": count, "listener_stopped": stop_listener}

    def _consume_pair_code(self, code: str) -> dict[str, Any] | None:
        now = time.time()
        with self._lock:
            entry = self._pending_codes.pop(code, None)
        if entry is None or entry["expires_at"] <= now:
            return None
        return entry

    def _authenticate_cookie(self, cookie_header: str) -> dict[str, Any] | None:
        raw_val = ""
        for part in cookie_header.split(";"):
            k, _, v = part.strip().partition("=")
            if k == "sallim_mobile":
                raw_val = v
                break
        if "." not in raw_val:
            return None
        dev_id, _, tok = raw_val.partition(".")
        if not dev_id or not tok:
            return None
        with self.ledger.connect() as conn:
            row = conn.execute("SELECT * FROM paired_device WHERE id = ?", (dev_id,)).fetchone()
            if row is None or row["revoked_at"] is not None:
                return None
            if not hmac.compare_digest(_token_sha256(tok), row["token_hash"]):
                return None
            conn.execute("UPDATE paired_device SET last_seen_at = ? WHERE id = ?", (now_ts(), dev_id))
            conn.commit()
            return dict(row)

    def _build_handler(self):
        srv = self

        class MobileHandler(BaseHTTPRequestHandler):
            protocol_version = "HTTP/1.1"

            def log_message(self, format: str, *args: Any) -> None:
                return

            def _send_headers(
                self,
                code: int,
                content_type: str,
                *,
                extra: dict[str, str] | None = None,
                content_length: int | None = None,
            ) -> None:
                self.send_response(code)
                self.send_header("Content-Type", content_type)
                self.send_header("Content-Security-Policy", MOBILE_CSP)
                self.send_header("X-Content-Type-Options", "nosniff")
                self.send_header("X-Frame-Options", "DENY")
                self.send_header("Cache-Control", "no-store")
                if content_length is not None:
                    self.send_header("Content-Length", str(content_length))
                # CORS 헤더 절대 미노출
                if extra:
                    for k, v in extra.items():
                        self.send_header(k, v)
                self.end_headers()

            def _send_json(self, code: int, payload: dict[str, Any], *, extra: dict[str, str] | None = None) -> None:
                body = json.dumps(payload, ensure_ascii=False).encode("utf-8")
                self._send_headers(code, "application/json; charset=utf-8", extra=extra, content_length=len(body))
                self.wfile.write(body)

            def _read_body_bytes(self, max_bytes: int = 12_000_000) -> bytes:
                length = int(self.headers.get("Content-Length", "0"))
                if length <= 0:
                    return b""
                return self.rfile.read(min(length, max_bytes))

            def _read_json(self) -> dict[str, Any]:
                raw = self._read_body_bytes(2_000_000)
                if not raw:
                    return {}
                return json.loads(raw.decode("utf-8"))

            def _check_origin(self) -> bool:
                origin = self.headers.get("Origin")
                if not origin:
                    return True
                host = self.headers.get("Host", "")
                allowed = {f"http://{host}", f"https://{host}", srv.base_url}
                return origin in allowed

            def _require_device(self) -> dict[str, Any] | None:
                dev = srv._authenticate_cookie(self.headers.get("Cookie", ""))
                if dev is None:
                    self._send_json(
                        HTTPStatus.UNAUTHORIZED,
                        {"ok": False, "error": "mobile_unauthorized", "message": "페어링된 모바일 세션이 없거나 해지되었습니다."},
                    )
                    return None
                return dev

            def _require_csrf(self, dev: dict[str, Any]) -> bool:
                csrf = self.headers.get("X-Kordel-Mobile-CSRF") or self.headers.get("X-Sallim-Mobile-CSRF", "")
                if not csrf or not hmac.compare_digest(csrf, dev["csrf_secret"]):
                    self._send_json(
                        HTTPStatus.FORBIDDEN,
                        {"ok": False, "error": "csrf_required", "message": "유효한 X-Kordel-Mobile-CSRF 헤더가 필요합니다."},
                    )
                    return False
                return True

            def do_OPTIONS(self) -> None:
                self._send_json(HTTPStatus.FORBIDDEN, {"ok": False, "error": "cors_forbidden"})

            def _require_visible_matter(self, mid: str) -> dict[str, Any] | None:
                m = srv.ledger.get_matter(mid, include_locked=False, include_hush=False)
                if m is not None:
                    return m
                hidden_m = srv.ledger.get_matter(mid, include_locked=True, include_hush=True)
                status = HTTPStatus.FORBIDDEN if hidden_m is not None else HTTPStatus.NOT_FOUND
                msg = (
                    "비밀 서랍 건은 이 맥을 떠나지 않아 모바일에서 열람할 수 없습니다."
                    if (hidden_m is not None and hidden_m.get("hush"))
                    else "건을 찾을 수 없거나 잠긴 서랍입니다."
                )
                self._send_json(
                    status,
                    {
                        "ok": False,
                        "error": "NOT_VISIBLE",
                        "message": msg,
                    },
                )
                return None

            def do_GET(self) -> None:
                parsed = urllib.parse.urlparse(self.path)
                qs = urllib.parse.parse_qs(parsed.query)
                path = parsed.path

                if path in FORBIDDEN_MOBILE_PATHS:
                    self._send_json(
                        HTTPStatus.FORBIDDEN,
                        {
                            "ok": False,
                            "error": "mobile_seal_forbidden",
                            "message": "모바일에서는 도장 결재·색인·출고를 직접 실행할 수 없습니다. 맥 본체에서만 허용됩니다.",
                        },
                    )
                    return

                # 1회용 QR 페어링 엔드포인트
                if path == "/m/pair":
                    code = (qs.get("code") or [""])[0]
                    entry = srv._consume_pair_code(code) if code else None
                    if entry is None:
                        self._send_json(
                            HTTPStatus.UNAUTHORIZED,
                            {"ok": False, "error": "invalid_or_expired_pair_code", "message": "QR 코드가 만료되었거나 이미 사용되었습니다."},
                        )
                        return

                    dev_id = f"dev:{secrets.token_hex(6)}"
                    dev_token = secrets.token_urlsafe(32)
                    csrf_secret = secrets.token_urlsafe(24)
                    now = now_ts()
                    with srv.ledger.connect() as conn:
                        conn.execute(
                            """
                            INSERT INTO paired_device(id, label, token_hash, csrf_secret, created_at, last_seen_at, revoked_at)
                            VALUES (?, ?, ?, ?, ?, ?, NULL)
                            """,
                            (dev_id, entry["label"], _token_sha256(dev_token), csrf_secret, now, now),
                        )
                        conn.commit()
                    srv.ledger.append_event(
                        "owner",
                        "device",
                        "mobile_device_paired",
                        None,
                        {"device_id": dev_id, "label": entry["label"]},
                    )
                    cookie = f"sallim_mobile={dev_id}.{dev_token}; HttpOnly; SameSite=Strict; Path=/m"
                    self._send_headers(
                        HTTPStatus.SEE_OTHER,
                        "text/plain; charset=utf-8",
                        extra={"Set-Cookie": cookie, "Location": "/m"},
                        content_length=0,
                    )
                    return

                if path == "/m/manifest.webmanifest":
                    manifest = {
                        "name": "Kordel Companion",
                        "short_name": "Kordel",
                        "start_url": "/m",
                        "scope": "/m",
                        "display": "standalone",
                        "background_color": "#f4f2ec",
                        "theme_color": "#1b684b",
                    }
                    raw = json.dumps(manifest, ensure_ascii=False).encode("utf-8")
                    self._send_headers(HTTPStatus.OK, "application/manifest+json; charset=utf-8", content_length=len(raw))
                    self.wfile.write(raw)
                    return

                # 이후 모든 경로는 페어링된 기기 쿠키 필수 (미인증 401)
                dev = self._require_device()
                if dev is None:
                    return

                if path in ("/m", "/m/"):
                    doc = _render_mobile_pwa_html(dev["csrf_secret"], dev["id"], srv.matter_id).encode("utf-8")
                    self._send_headers(HTTPStatus.OK, "text/html; charset=utf-8", content_length=len(doc))
                    self.wfile.write(doc)
                    return

                if path == "/m/api/state":
                    mid = (qs.get("matter_id") or [srv.matter_id])[0]
                    if self._require_visible_matter(mid) is None:
                        return
                    ledger = srv.ledger
                    chain = ledger.verify_chain()
                    facts = ledger.list_facts(mid, include_locked=False)
                    matters = ledger.list_matters(include_locked=False, include_hush=False)
                    open_turns = ledger.list_open_turns(mid)
                    with ledger.connect() as conn:
                        latest_view = conn.execute(
                            "SELECT * FROM view_artifact WHERE matter_id = ? ORDER BY created_at DESC, input_gen DESC LIMIT 1",
                            (mid,),
                        ).fetchone()
                        artifacts = [
                            dict(r)
                            for r in conn.execute(
                                "SELECT * FROM artifact WHERE matter_id = ? ORDER BY slot_pos ASC, updated_at DESC",
                                (mid,),
                            ).fetchall()
                        ]
                        effects = [
                            dict(r)
                            for r in conn.execute(
                                "SELECT * FROM effect WHERE matter_id = ? ORDER BY created_seq DESC LIMIT 10",
                                (mid,),
                            ).fetchall()
                        ]
                        unseen_ops = [
                            dict(r)
                            for r in conn.execute("SELECT * FROM op WHERE matter_id = ? AND unseen = 1", (mid,)).fetchall()
                        ]
                        ask_rows = conn.execute(
                            "SELECT * FROM ask WHERE matter_id = ? AND state = 'queued' ORDER BY created_at ASC",
                            (mid,),
                        ).fetchall()
                    asks = [{**dict(r), "options": json.loads(r["options_json"])} for r in ask_rows]
                    self._send_json(
                        HTTPStatus.OK,
                        {
                            "ok": True,
                            "device_id": dev["id"],
                            "csrf_token": dev["csrf_secret"],
                            "matter_id": mid,
                            "matters": matters,
                            "chain": chain,
                            "latest_view": dict(latest_view) if latest_view else None,
                            "artifacts": artifacts,
                            "facts": facts,
                            "asks": asks,
                            "effects": effects,
                            "unseen_ops": unseen_ops,
                            "open_turns": open_turns,
                            "jobs": srv.jobs.list_jobs(mid, limit=10),
                            "browse_reports": ledger.list_browse_reports(mid, limit=8, shot_url_prefix="/m/api/browser-shot"),
                            "web_facts": ledger.list_web_facts(mid),
                            "seal_requests": srv.list_seal_requests()[-10:],
                            "voice_messenger": srv.voice_messenger.status() if srv.voice_messenger is not None else None,
                        },
                    )
                    return

                if path in ("/m/api/voice-messenger/status", "/api/voice-messenger/status"):
                    if srv.voice_messenger is None:
                        self._send_json(HTTPStatus.OK, {"ok": True, "enabled": False})
                        return
                    self._send_json(HTTPStatus.OK, srv.voice_messenger.status())
                    return

                if path.startswith("/m/api/browser-shot/"):
                    raw_name = urllib.parse.unquote(path[len("/m/api/browser-shot/") :]).strip()
                    if not re.fullmatch(r"[A-Za-z0-9_.-]+\.png", raw_name) or ".." in raw_name or "/" in raw_name:
                        self._send_json(HTTPStatus.BAD_REQUEST, {"ok": False, "error": "invalid_shot_name"})
                        return
                    shots_root = (srv.ledger.db_path.parent / "browser_shots").resolve()
                    target = (shots_root / raw_name).resolve()
                    if target.parent != shots_root or not target.exists() or not target.is_file():
                        self._send_json(HTTPStatus.NOT_FOUND, {"ok": False, "error": "shot_not_found"})
                        return
                    with srv.ledger.connect() as conn:
                        bjob = conn.execute(
                            """
                            SELECT m.locked, m.hush FROM browse_report br
                            JOIN matter m ON m.id = br.matter_id
                            WHERE br.screenshot_name = ?
                            LIMIT 1
                            """,
                            (raw_name,),
                        ).fetchone()
                    if bjob is not None and (bjob["locked"] or bjob["hush"]):
                        self._send_json(HTTPStatus.FORBIDDEN, {"ok": False, "error": "NOT_VISIBLE"})
                        return
                    png_bytes = target.read_bytes()
                    self._send_headers(HTTPStatus.OK, "image/png", content_length=len(png_bytes))
                    self.wfile.write(png_bytes)
                    return

                if path == "/m/api/find":
                    q = (qs.get("q") or [""])[0]
                    mid = (qs.get("matter_id") or [None])[0]
                    if mid is not None and self._require_visible_matter(mid) is None:
                        return
                    res = search_blocks(srv.ledger, q, matter_id=mid, limit=10, include_locked=False)
                    # 비밀 서랍(hush=1) 건의 검색 결과는 모바일로 절대 노출하지 않음
                    with srv.ledger.connect() as conn:
                        hush_ids = {r["id"] for r in conn.execute("SELECT id FROM matter WHERE hush = 1").fetchall()}
                    if hush_ids and res.get("hits"):
                        res["hits"] = [h for h in res["hits"] if h.get("matter_id") not in hush_ids]
                        res["total"] = len(res["hits"])
                    self._send_json(HTTPStatus.OK, res)
                    return

                if path == "/m/api/open":
                    bid = (qs.get("block_id") or [None])[0]
                    blob_id = (qs.get("blob_id") or [None])[0]
                    with srv.ledger.connect() as conn:
                        if bid is not None:
                            row = conn.execute(
                                """
                                SELECT b.*, bl.path, bl.sha256, m.locked, m.hush
                                FROM block b JOIN blob bl ON bl.id = b.blob_id JOIN matter m ON m.id = b.matter_id
                                WHERE b.id = ?
                                """,
                                (int(bid),),
                            ).fetchone()
                            if row is None or row["locked"] or row["hush"]:
                                self._send_json(HTTPStatus.NOT_FOUND, {"ok": False, "error": "block_not_found"})
                                return
                            self._send_json(HTTPStatus.OK, {"ok": True, "block": dict(row)})
                            return
                        if blob_id:
                            rows = conn.execute(
                                """
                                SELECT b.*, bl.path, bl.sha256, m.locked, m.hush
                                FROM block b JOIN blob bl ON bl.id = b.blob_id JOIN matter m ON m.id = b.matter_id
                                WHERE b.blob_id = ? ORDER BY b.ord ASC LIMIT 40
                                """,
                                (blob_id,),
                            ).fetchall()
                            if not rows or rows[0]["locked"] or rows[0]["hush"]:
                                self._send_json(HTTPStatus.NOT_FOUND, {"ok": False, "error": "blob_not_found"})
                                return
                            self._send_json(HTTPStatus.OK, {"ok": True, "blob_id": blob_id, "blocks": [dict(r) for r in rows]})
                            return
                    self._send_json(HTTPStatus.BAD_REQUEST, {"ok": False, "error": "block_id_or_blob_id_required"})
                    return

                if path.startswith("/m/api/jobs/") and path.endswith("/events"):
                    job_id = urllib.parse.unquote(path[len("/m/api/jobs/") : -len("/events")])
                    last_seq = int((qs.get("last_seq") or [self.headers.get("Last-Event-ID", "0")])[0] or "0")
                    self.send_response(HTTPStatus.OK)
                    self.send_header("Content-Type", "text/event-stream; charset=utf-8")
                    self.send_header("Cache-Control", "no-store")
                    self.send_header("Connection", "close")
                    self.send_header("X-Content-Type-Options", "nosniff")
                    self.end_headers()
                    try:
                        for chunk in srv.jobs.iter_sse(job_id, last_seq=last_seq):
                            self.wfile.write(chunk)
                            self.wfile.flush()
                    except (BrokenPipeError, ConnectionResetError):
                        pass
                    self.close_connection = True
                    return

                if path in ("/m/api/voice-call/events", "/api/voice-call/events"):
                    self.send_response(HTTPStatus.OK)
                    self.send_header("Content-Type", "text/event-stream; charset=utf-8")
                    self.send_header("Cache-Control", "no-store")
                    self.send_header("Connection", "close")
                    self.send_header("X-Content-Type-Options", "nosniff")
                    self.end_headers()
                    once = (qs.get("once") or ["0"])[0] == "1"
                    vc = srv.voice_channel
                    if vc is None:
                        self.wfile.write(b"event: voice_call_idle\ndata: {\"ok\":true,\"active\":false}\n\n")
                        self.wfile.flush()
                    else:
                        q_sub = vc.subscribe_sse()
                        try:
                            self.wfile.write(b"event: voice_call_ready\ndata: {\"ok\":true}\n\n")
                            self.wfile.flush()
                            while not once:
                                try:
                                    chunk = q_sub.get(timeout=5.0)
                                    self.wfile.write(chunk.encode("utf-8"))
                                    self.wfile.flush()
                                except queue.Empty:
                                    self.wfile.write(b": heartbeat\n\n")
                                    self.wfile.flush()
                                    break
                        except (BrokenPipeError, ConnectionResetError):
                            pass
                        finally:
                            vc.unsubscribe_sse(q_sub)
                    self.close_connection = True
                    return

                if path in ("/m/api/voice-messenger/mode", "/api/voice-messenger/mode"):
                    if srv.voice_messenger is None:
                        self._send_json(HTTPStatus.SERVICE_UNAVAILABLE, {"ok": False, "error": "voice_messenger_unavailable"})
                        return
                    try:
                        res = srv.voice_messenger.set_mode(
                            read_mode=body.get("read_mode"),
                            dnd=body.get("dnd"),
                            allowed_rooms=body.get("allowed_rooms"),
                            muted_rooms=body.get("muted_rooms"),
                        )
                        self._send_json(HTTPStatus.OK, res)
                    except VoiceMessengerRefusal as exc:
                        self._send_json(HTTPStatus.BAD_REQUEST, exc.to_dict())
                    return

                if path in ("/m/api/voice-messenger/incoming", "/api/voice-messenger/incoming"):
                    if srv.voice_messenger is None:
                        self._send_json(HTTPStatus.SERVICE_UNAVAILABLE, {"ok": False, "error": "voice_messenger_unavailable"})
                        return
                    try:
                        res = srv.voice_messenger.ingest_incoming(
                            channel=str(body.get("channel") or "kakao_companion"),
                            room_id=str(body.get("room_id") or ""),
                            sender=str(body.get("sender") or ""),
                            text=str(body.get("text") or ""),
                            reply_to=body.get("reply_to"),
                            member_count=int(body.get("member_count", 2)),
                            is_broadcast=bool(body.get("is_broadcast", False)),
                            verified_room=bool(body.get("verified_room", True)),
                        )
                        self._send_json(HTTPStatus.OK, res)
                    except VoiceMessengerRefusal as exc:
                        self._send_json(HTTPStatus.BAD_REQUEST, exc.to_dict())
                    return

                if path in ("/m/api/voice-messenger/dictate", "/api/voice-messenger/dictate"):
                    if srv.voice_messenger is None:
                        self._send_json(HTTPStatus.SERVICE_UNAVAILABLE, {"ok": False, "error": "voice_messenger_unavailable"})
                        return
                    try:
                        res = srv.voice_messenger.prepare_reply(
                            spoken_text=str(body.get("spoken_text") or body.get("text") or ""),
                            matter_id=mid,
                            mode=str(body.get("mode") or "verbatim"),
                            channel=body.get("channel"),
                            room_id=body.get("room_id"),
                            recipient=body.get("recipient"),
                            reply_to=body.get("reply_to"),
                            member_count=body.get("member_count"),
                            is_broadcast=body.get("is_broadcast"),
                            verified_room=body.get("verified_room"),
                        )
                        self._send_json(HTTPStatus.OK, res)
                    except VoiceMessengerRefusal as exc:
                        self._send_json(HTTPStatus.BAD_REQUEST, exc.to_dict())
                    return

                if path in ("/m/api/voice-messenger/confirm", "/api/voice-messenger/confirm"):
                    if srv.voice_messenger is None:
                        self._send_json(HTTPStatus.SERVICE_UNAVAILABLE, {"ok": False, "error": "voice_messenger_unavailable"})
                        return
                    try:
                        res = srv.voice_messenger.confirm_reply(
                            challenge_id=str(body.get("challenge_id") or ""),
                            spoken_answer=body.get("spoken_answer"),
                            audio_path=body.get("audio_path"),
                        )
                        self._send_json(HTTPStatus.OK, res)
                    except VoiceMessengerRefusal as exc:
                        status_code = HTTPStatus.CONFLICT if exc.code == "VOICE_CONFIRM_REPLAYED" else HTTPStatus.BAD_REQUEST
                        self._send_json(status_code, exc.to_dict())
                    return

                self._send_json(HTTPStatus.NOT_FOUND, {"ok": False, "error": "not_found"})

            def do_POST(self) -> None:
                parsed = urllib.parse.urlparse(self.path)
                path = parsed.path

                # 외부 발송 도장/승인/색인/출고는 모바일에서 원천 금지 (403 mobile_seal_forbidden)
                if path in FORBIDDEN_MOBILE_PATHS:
                    self._send_json(
                        HTTPStatus.FORBIDDEN,
                        {
                            "ok": False,
                            "error": "mobile_seal_forbidden",
                            "message": "모바일에서는 도장 결재·색인·출고를 직접 실행할 수 없습니다. 맥 본체에서만 허용됩니다.",
                        },
                    )
                    return

                dev = self._require_device()
                if dev is None:
                    return
                if not self._check_origin():
                    self._send_json(HTTPStatus.FORBIDDEN, {"ok": False, "error": "forbidden_origin"})
                    return
                if not self._require_csrf(dev):
                    return

                # 음성 STT (raw audio bytes or base64 JSON)
                if path == "/m/api/voice/stt":
                    ct = (self.headers.get("Content-Type") or "").lower()
                    raw = self._read_body_bytes(12_000_000)
                    ext = ".caf"
                    if "application/json" in ct:
                        payload = json.loads(raw.decode("utf-8") or "{}")
                        raw = base64.b64decode(payload.get("audio_base64", ""))
                        ext = payload.get("ext", ".caf")
                    elif "wav" in ct:
                        ext = ".wav"
                    elif "mp4" in ct or "m4a" in ct:
                        ext = ".m4a"
                    elif "webm" in ct:
                        ext = ".webm"
                    if not raw:
                        self._send_json(HTTPStatus.BAD_REQUEST, {"ok": False, "error": "empty_audio"})
                        return
                    with tempfile.NamedTemporaryFile(suffix=ext, delete=False) as tf:
                        tf.write(raw)
                        tmp_path = tf.name
                    try:
                        res = native_stt(tmp_path)
                    finally:
                        try:
                            os.unlink(tmp_path)
                        except OSError:
                            pass
                    self._send_json(HTTPStatus.OK, res)
                    return

                # 음성 TTS (audio/x-caf stream)
                if path == "/m/api/voice/tts":
                    body = self._read_json()
                    text = (body.get("text") or "").strip()
                    if not text:
                        self._send_json(HTTPStatus.BAD_REQUEST, {"ok": False, "error": "empty_text"})
                        return
                    with tempfile.NamedTemporaryFile(suffix=".caf", delete=False) as tf:
                        tmp_out = tf.name
                    try:
                        res = native_tts(text, out_path=tmp_out, play=False)
                        if not res.get("ok") or not Path(tmp_out).exists():
                            self._send_json(HTTPStatus.INTERNAL_SERVER_ERROR, {"ok": False, "error": res.get("error", "tts_failed")})
                            return
                        audio_bytes = Path(tmp_out).read_bytes()
                    finally:
                        try:
                            os.unlink(tmp_out)
                        except OSError:
                            pass
                    self._send_headers(HTTPStatus.OK, "audio/x-caf", content_length=len(audio_bytes))
                    self.wfile.write(audio_bytes)
                    return

                body = self._read_json()
                mid = body.get("matter_id") or srv.matter_id

                if path == "/m/api/ask":
                    if self._require_visible_matter(mid) is None:
                        return
                    prompt = (body.get("prompt") or "").strip()
                    if not prompt:
                        self._send_json(HTTPStatus.BAD_REQUEST, {"ok": False, "error": "empty_prompt"})
                        return
                    mode = body.get("mode", "auto")
                    job = srv.jobs.submit(mid, prompt, mode=mode, reply_to_ask_id=body.get("reply_to_ask_id"))
                    self._send_json(HTTPStatus.ACCEPTED, {"ok": True, "job_id": job.id, "status": job.status})
                    return

                if path.startswith("/m/api/jobs/") and path.endswith("/cancel"):
                    job_id = urllib.parse.unquote(path[len("/m/api/jobs/") : -len("/cancel")])
                    self._send_json(HTTPStatus.OK, srv.jobs.cancel(job_id))
                    return

                if path.startswith("/m/api/asks/") and path.endswith("/answer"):
                    ask_id = urllib.parse.unquote(path[len("/m/api/asks/") : -len("/answer")])
                    with srv.ledger.connect() as conn:
                        ask_row = conn.execute("SELECT matter_id FROM ask WHERE id = ?", (ask_id,)).fetchone()
                    if ask_row is None:
                        self._send_json(HTTPStatus.NOT_FOUND, {"ok": False, "error": "ask_not_found"})
                        return
                    if self._require_visible_matter(ask_row["matter_id"]) is None:
                        return
                    ans = (body.get("answer") or "").strip()
                    try:
                        updated = answer_ask_compat(srv.ledger, ask_id, ans)
                    except KeyError:
                        self._send_json(HTTPStatus.NOT_FOUND, {"ok": False, "error": "ask_not_found"})
                        return
                    except (ValueError, DomainRefusal) as exc:
                        self._send_json(HTTPStatus.BAD_REQUEST, {"ok": False, "error": str(exc)})
                        return
                    resume_job_id = None
                    if body.get("auto_resume", True):
                        resume_prompt = (
                            f"이전 질문({updated['question']})에 대한 주인의 답변은 '{ans}'입니다. "
                            f"이 답변을 반영해 작업을 이어서 마무리하세요."
                        )
                        j = srv.jobs.submit(
                            updated["matter_id"],
                            resume_prompt,
                            mode=body.get("mode", "offline"),
                            reply_to_ask_id=ask_id,
                        )
                        resume_job_id = j.id
                    self._send_json(HTTPStatus.OK, {"ok": True, "ask": updated, "resume_job_id": resume_job_id})
                    return

                if path == "/m/api/turn":
                    if self._require_visible_matter(mid) is None:
                        return
                    text = (body.get("text") or "").strip()
                    art_id = body.get("artifact_id") or f"art:notice:{mid}"
                    default_path = body.get("draft_path") or "안내문구"
                    if body.get("mode", "natural") == "natural" and body.get("draft_val") is None:
                        parsed_path, parsed_val = parse_natural_voice_edit(text, default_path)
                    else:
                        parsed_path = default_path
                        parsed_val = body.get("draft_val") if body.get("draft_val") is not None else text
                    with srv.ledger.connect() as conn:
                        exists = conn.execute("SELECT 1 FROM artifact WHERE id = ?", (art_id,)).fetchone()
                    if exists is None:
                        srv.ledger.upsert_artifact(art_id, mid, "안내문", kind="notice", placed_by="ai", actor="maker")
                    tid = srv.ledger.add_turn(
                        mid,
                        "owner",
                        text,
                        device_id=dev["id"],
                        draft_artifact_id=art_id,
                        draft_path=parsed_path,
                        draft_val=parsed_val,
                    )
                    self._send_json(
                        HTTPStatus.OK,
                        {"ok": True, "turn_id": tid, "parsed_path": parsed_path, "parsed_val": parsed_val},
                    )
                    return

                if path == "/m/api/knot":
                    if self._require_visible_matter(mid) is None:
                        return
                    occ = body.get("occ", "2027-01-09")
                    res = srv.ledger.commit_knot(mid, seen_on_screen=bool(body.get("seen_on_screen", False)))
                    if res.get("net_op_ids"):
                        with srv.ledger.connect() as conn:
                            qmarks = ",".join("?" for _ in res["net_op_ids"])
                            ops = conn.execute(
                                f"SELECT path, new_val FROM op WHERE id IN ({qmarks})", tuple(res["net_op_ids"])
                            ).fetchall()
                        for o in ops:
                            if o["path"] in PINNABLE_RECIPE_PATHS:
                                srv.ledger.add_pin(mid, occ, o["path"], o["new_val"])
                    recipe_res = None
                    try:
                        recipe_res = run_schedule_tuition_recipe(srv.ledger, matter_id=mid, occ=occ)
                    except Exception:
                        pass
                    self._send_json(
                        HTTPStatus.OK,
                        {
                            "ok": True,
                            **res,
                            "view_updated": recipe_res is not None,
                            "latest_rendered": recipe_res["rendered"] if recipe_res else None,
                        },
                    )
                    return

                if path == "/m/api/seen":
                    if self._require_visible_matter(mid) is None:
                        return
                    cnt = srv.ledger.mark_ops_seen(mid)
                    self._send_json(HTTPStatus.OK, {"ok": True, "marked_seen": cnt})
                    return

                if path == "/m/api/offline-patch":
                    patches = body.get("patches")
                    if patches is None:
                        patches = [body]
                    for p in patches:
                        pm = p.get("matter_id") or mid
                        if self._require_visible_matter(pm) is None:
                            return
                    results: list[dict[str, Any]] = []
                    merged_matters: set[str] = set()
                    for p in patches:
                        pm = p.get("matter_id") or mid
                        art_id = p.get("artifact_id") or f"art:notice:{pm}"
                        # 아티팩트가 없으면 기본 안내문 아티팩트 생성 보장
                        with srv.ledger.connect() as conn:
                            exists = conn.execute("SELECT 1 FROM artifact WHERE id = ?", (art_id,)).fetchone()
                        if exists is None:
                            srv.ledger.upsert_artifact(art_id, pm, "안내문", kind="notice", placed_by="ai", actor="maker")
                        r = srv.ledger.apply_offline_patch(
                            device_id=dev["id"],
                            device_seq=int(p["device_seq"]),
                            matter_id=pm,
                            artifact_id=art_id,
                            path=str(p.get("path") or "안내문구"),
                            base_val=p.get("base_val"),
                            new_val=str(p.get("new_val") or ""),
                            voice="input" if p.get("voice") == "input" else "live",
                        )
                        results.append(r)
                        if r.get("status") == "merged":
                            merged_matters.add(pm)
                    for pm in merged_matters:
                        try:
                            run_schedule_tuition_recipe(srv.ledger, matter_id=pm)
                        except Exception:
                            pass
                    self._send_json(HTTPStatus.OK, {"ok": True, "results": results})
                    return

                if path == "/m/api/effect/request_seal":
                    eff_id = (body.get("effect_id") or "").strip()
                    eff = srv.ledger.get_effect(eff_id)
                    if eff is None:
                        self._send_json(HTTPStatus.NOT_FOUND, {"ok": False, "error": "effect_not_found"})
                        return
                    if self._require_visible_matter(eff["matter_id"]) is None:
                        return
                    req_rec = {
                        "id": f"sealreq:{secrets.token_hex(4)}",
                        "effect_id": eff["id"],
                        "matter_id": eff["matter_id"],
                        "purpose": eff["purpose"],
                        "requested_by_device": dev["id"],
                        "requested_at": now_ts(),
                    }
                    with srv._lock:
                        srv._seal_requests.append(req_rec)
                    srv.ledger.append_event(
                        "owner",
                        "device",
                        "mobile_seal_requested",
                        eff["matter_id"],
                        {"effect_id": eff["id"], "device_id": dev["id"]},
                    )
                    if srv.on_seal_request:
                        try:
                            srv.on_seal_request(req_rec)
                        except Exception:
                            pass
                    self._send_json(
                        HTTPStatus.OK,
                        {
                            "ok": True,
                            "request": req_rec,
                            "approved": False,
                            "message": "맥 본체로 도장 결재 요청을 전송했습니다. 실제 승인은 맥 네이티브 도장 창에서만 가능합니다.",
                        },
                    )
                    return

                if path == "/m/api/effect/cancel":
                    eff_id = (body.get("effect_id") or "").strip()
                    eff = srv.ledger.get_effect(eff_id)
                    if eff is None:
                        self._send_json(HTTPStatus.NOT_FOUND, {"ok": False, "error": "effect_not_found"})
                        return
                    if self._require_visible_matter(eff["matter_id"]) is None:
                        return
                    if eff["state"] not in ("draft", "approved"):
                        self._send_json(HTTPStatus.CONFLICT, {"ok": False, "error": f"cannot_cancel_state:{eff['state']}"})
                        return
                    with srv.ledger.connect() as conn:
                        conn.execute("UPDATE effect SET state = 'cancelled' WHERE id = ?", (eff_id,))
                        conn.commit()
                    srv.ledger.append_event(
                        "owner",
                        "device",
                        "effect_cancelled_from_mobile",
                        eff["matter_id"],
                        {"effect_id": eff_id, "device_id": dev["id"]},
                    )
                    self._send_json(HTTPStatus.OK, {"ok": True, "effect_id": eff_id, "state": "cancelled"})
                    return

                if (path.startswith("/m/api/voice-call/") or path.startswith("/api/voice-call/")) and path.endswith("/abort"):
                    prefix = "/m/api/voice-call/" if path.startswith("/m/api/voice-call/") else "/api/voice-call/"
                    call_id = urllib.parse.unquote(path[len(prefix) : -len("/abort")])
                    vc = srv.voice_channel
                    if vc is None:
                        self._send_json(HTTPStatus.NOT_FOUND, {"ok": False, "error": "voice_call_not_active", "call_id": call_id})
                        return
                    try:
                        res = vc.abort_call(call_id, reason=str(body.get("reason") or "mobile_emergency_stop"))
                        self._send_json(HTTPStatus.OK, res)
                    except Exception as exc:
                        self._send_json(HTTPStatus.NOT_FOUND, {"ok": False, "error": str(exc), "code": getattr(exc, "code", "VOICE_CALL_NOT_FOUND")})
                    return

                if (path.startswith("/m/api/voice-call/") or path.startswith("/api/voice-call/")) and path.endswith("/transfer"):
                    prefix = "/m/api/voice-call/" if path.startswith("/m/api/voice-call/") else "/api/voice-call/"
                    call_id = urllib.parse.unquote(path[len(prefix) : -len("/transfer")])
                    owner_phone = str(body.get("owner_phone") or "").strip()
                    vc = srv.voice_channel
                    if vc is None:
                        self._send_json(HTTPStatus.NOT_FOUND, {"ok": False, "error": "voice_call_not_active", "call_id": call_id})
                        return
                    try:
                        res = vc.transfer_to_owner(call_id, owner_phone)
                        self._send_json(HTTPStatus.OK, res)
                    except Exception as exc:
                        self._send_json(HTTPStatus.BAD_REQUEST, {"ok": False, "error": str(exc), "code": getattr(exc, "code", "VOICE_CALL_ERROR")})
                    return

                if path in ("/m/api/voice-messenger/mode", "/api/voice-messenger/mode"):
                    if srv.voice_messenger is None:
                        self._send_json(HTTPStatus.SERVICE_UNAVAILABLE, {"ok": False, "error": "voice_messenger_unavailable"})
                        return
                    try:
                        res = srv.voice_messenger.set_mode(
                            read_mode=body.get("read_mode"),
                            dnd=body.get("dnd"),
                            allowed_rooms=body.get("allowed_rooms"),
                            muted_rooms=body.get("muted_rooms"),
                        )
                        self._send_json(HTTPStatus.OK, res)
                    except VoiceMessengerRefusal as exc:
                        self._send_json(HTTPStatus.BAD_REQUEST, exc.to_dict())
                    return

                if path in ("/m/api/voice-messenger/incoming", "/api/voice-messenger/incoming"):
                    if srv.voice_messenger is None:
                        self._send_json(HTTPStatus.SERVICE_UNAVAILABLE, {"ok": False, "error": "voice_messenger_unavailable"})
                        return
                    try:
                        res = srv.voice_messenger.ingest_incoming(
                            channel=str(body.get("channel") or "kakao_companion"),
                            room_id=str(body.get("room_id") or ""),
                            sender=str(body.get("sender") or ""),
                            text=str(body.get("text") or ""),
                            reply_to=body.get("reply_to"),
                            member_count=int(body.get("member_count", 2)),
                            is_broadcast=bool(body.get("is_broadcast", False)),
                            verified_room=bool(body.get("verified_room", True)),
                        )
                        self._send_json(HTTPStatus.OK, res)
                    except VoiceMessengerRefusal as exc:
                        self._send_json(HTTPStatus.BAD_REQUEST, exc.to_dict())
                    return

                if path in ("/m/api/voice-messenger/dictate", "/api/voice-messenger/dictate"):
                    if srv.voice_messenger is None:
                        self._send_json(HTTPStatus.SERVICE_UNAVAILABLE, {"ok": False, "error": "voice_messenger_unavailable"})
                        return
                    try:
                        res = srv.voice_messenger.prepare_reply(
                            spoken_text=str(body.get("spoken_text") or body.get("text") or ""),
                            matter_id=mid,
                            mode=str(body.get("mode") or "verbatim"),
                            channel=body.get("channel"),
                            room_id=body.get("room_id"),
                            recipient=body.get("recipient"),
                            reply_to=body.get("reply_to"),
                            member_count=body.get("member_count"),
                            is_broadcast=body.get("is_broadcast"),
                            verified_room=body.get("verified_room"),
                        )
                        self._send_json(HTTPStatus.OK, res)
                    except VoiceMessengerRefusal as exc:
                        self._send_json(HTTPStatus.BAD_REQUEST, exc.to_dict())
                    return

                if path in ("/m/api/voice-messenger/confirm", "/api/voice-messenger/confirm"):
                    if srv.voice_messenger is None:
                        self._send_json(HTTPStatus.SERVICE_UNAVAILABLE, {"ok": False, "error": "voice_messenger_unavailable"})
                        return
                    try:
                        res = srv.voice_messenger.confirm_reply(
                            challenge_id=str(body.get("challenge_id") or ""),
                            spoken_answer=body.get("spoken_answer"),
                            audio_path=body.get("audio_path"),
                        )
                        self._send_json(HTTPStatus.OK, res)
                    except VoiceMessengerRefusal as exc:
                        status_code = HTTPStatus.CONFLICT if exc.code == "VOICE_CONFIRM_REPLAYED" else HTTPStatus.BAD_REQUEST
                        self._send_json(status_code, exc.to_dict())
                    return

                self._send_json(HTTPStatus.NOT_FOUND, {"ok": False, "error": "not_found"})

        return MobileHandler
