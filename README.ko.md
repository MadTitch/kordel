<p align="center">
  <img src="docs/assets/promo-bento-ko.png" alt="코델(Kordel) — AI 네이티브 운영체제 6대 핵심 특징" width="100%" />
</p>

<p align="center">
  <strong><a href="README.md">English</a></strong> · <strong><a href="README.ko.md">한국어</a></strong>
</p>

<p align="center">
  <img src="https://img.shields.io/badge/macOS-Apple%20Silicon%20%7C%20macOS%2026%20지원-0B1020?style=flat-square&logo=apple&logoColor=white" alt="macOS Apple Silicon" />
  <img src="https://img.shields.io/badge/MCP%20시스템콜-27종%20결정론-1B684B?style=flat-square" alt="27 MCP Syscalls" />
  <img src="https://img.shields.io/badge/통합%20졸업%20시험-94%2F94%20PASS%20(14대%20스위트)-14563D?style=flat-square" alt="94/94 Tests Pass" />
  <img src="https://img.shields.io/badge/라이선스-Apache%202.0-D9A85B?style=flat-square" alt="Apache 2.0" />
</p>

---

# 코델 (Kordel)

**AI가 입주해 문서·웹·앱·전화·코딩을 돌리고, 마지막 ‘도장’만 내가 찍는 AI 네이티브 OS**

**Kordel**은 사용자의 맥(Mac) 로컬 문서(`.hwp`, `.hwpx`, `.xlsx`, `.docx`, `.pdf`, 2단 스캔 OCR), 웹 조사, 레거시 데스크톱 앱 조작, 예약 전화 심부름, 윈도우 `.exe` 리패키징, 그리고 백그라운드 병렬 Git 코딩 공방까지 **단일 SQLite SHA-256 해시 사슬 장부**와 **macOS 네이티브 본체 도장(`Kordel Seal`)** 아래 안전하게 통합하는 개인용 AI 운영체제입니다.

---

## 왜 Kordel인가?

기존 AI 에이전트는 구조적으로 두 가지 위험을 안고 있습니다.

1. **셸 권한을 통째로 쥔 에이전트의 사고 위험** — PDF·이메일·웹페이지에 숨은 간접 프롬프트 인젝션 한 줄로 SSH 키가 유출되거나, 장애 재시도 중 같은 문자·이메일·결제가 중복 발송될 수 있습니다.
2. **클라우드 화면 클릭 봇의 느림·유출·환각** — 민감한 개인 문서를 외부 클라우드로 올려야 하고, 마우스를 빼앗으며, 출고 문서에 출처 없는 숫자를 지어내고, 한도에 걸리면 작업이 그대로 끊깁니다.

**Kordel은 ‘지능(AI)’과 ‘권한(커널)’을 물리적·암호학적으로 분리합니다:**

- **결정론 대문 & 빈손 4줄 봉투 (`gate.py`)** — AI는 원시 API 키나 무제한 셸 권한을 갖지 못합니다. 모든 심부름은 동결된 권한 봉투 안에서만 실행되며, 외부 웹·플러그인 자료는 `grade=1`(참고 전용)로 격리되어 검증 사실을 변조하거나 발송을 일으킬 수 없습니다.
- **1회성 본체 네이티브 도장 (`sallim_native seal`)** — 브라우저 JS, AI 도구 호출, 페어링된 아이폰 어느 쪽도 `R2`/`R3` 외부 발송을 임의로 승인할 수 없습니다. 오직 이 맥 본체의 네이티브 `NSAlert` 도장 창에서 사용자가 직접 누른 TOCTOU 지문 승인만 통과합니다.
- **독립 증인 CAS (`witness.py`)** — 이메일·메신저·웹훅·전화 발송 직전 원자적 Compare-And-Swap 증인 영수증을 발급해, `SIGKILL` 강제 종료 및 재시도 상황에서도 **중복 발송 0건**을 보장합니다.
- **출처 결속 무손상 출고 (`export_cert/1`)** — 요약 카드와 `.hwpx` · `.xlsx` · `.pdf` · `.html` 출고 문서는 출처 없는 생숫자를 원천 차단하고, 모든 수치를 검증 사실(`fact:*`)에 결속한 사슬형 출고 증명서를 함께 발급합니다.

---

## 실제 구동 화면 스크린샷

*아래 4장의 이미지는 목업이 아니라, 실제 HWPX·XLSX·PDF 문서를 색인해 기동한 `Kordel` 로컬 서버(`MaruServer` · `MobileCompanionServer` · `/brains` · `/lens`)에서 직접 촬영한 작동 화면입니다.*

| 실제 메인 워크스페이스 (`한 장` · 질문 카드 · 도장 결재 · 공방 보고) | 두뇌 연결 센터 (`GET /brains` · 맥 내장 · 로컬 30B · 구독 이어달리기) |
| :---: | :---: |
| <img src="docs/assets/live-01-workspace.png" alt="Kordel 실제 메인 워크스페이스" width="100%" /> | <img src="docs/assets/live-02-brain-center.png" alt="Kordel 두뇌 연결 센터" width="100%" /> |
| **모바일 컴패니언 (`M3` 1회용 QR 페어링 & 본체 전용 도장 경계)** | **3단 작업대 (`한 판` · 원문 근거 · 12-연산 수업판 · `export_cert/1`)** |
| <img src="docs/assets/live-03-mobile-companion.png" alt="Kordel 모바일 컴패니언" width="100%" /> | <img src="docs/assets/live-04-interactive-board.png" alt="Kordel 3단 작업대 및 출고 증명서" width="100%" /> |

---

## 6대 핵심 기능 상세

### 1. 결정론 대문 · 1회성 본체 도장 · 독립 증인 CAS
- 모든 문서 색인, 사실, 수정 연산, 결재 초안, 출고 기록이 단일 불변 장부(SQLite SHA-256 해시 사슬)에 남습니다.
- 로컬 서버는 `127.0.0.1` 전용 + 기동마다 256비트 난수 세션 토큰 + `HttpOnly; SameSite=Strict` 쿠키 + CSRF + CORS 0개로 격리됩니다.
- 실발송 어댑터(SMTP TLS 이메일·Telegram·Slack·SignedWebhook·카카오톡 안드로이드 보조기기 HMAC `KORDEL1`) 전체가 독립 증인 CAS를 통과합니다.

### 2. 설치 0단계 · 0원 시작 4계층 두뇌 & 비밀 서랍 (`hush=1`)
- **Tier 1 (macOS 26 내장 무료 AI · `apple-llm`)**: 터미널·API 키·다운로드 없이 즉시 추론, 요금 `$0`, 데이터 100% 기기 내 처리.
- **Tier 2 (로컬 오픈 모델 원클릭 프리셋)**: RAM·디스크 여유 공간 자동 감지 후 **`Muse Glimmer 1.5 30B (Q4_K_M)`** (주력 전체 시스템콜 모드), **`Qwen3.5 4B`**, **`Gemma 4 E2B`** 선택 설치(여유 부족 시 `DISK_SPACE_INSUFFICIENT` 자동 보호).
- **Tier 3 (앱 내 계정 연결)**: Claude / OpenAI / Gemini 키와 OAuth 2.0 PKCE 토큰을 macOS Keychain(`app.kordel.credentials`)에만 저장.
- **Tier 4 (구독 CLI 자동 이어달리기)**: 이미 쓰는 `Claude` / `Codex` 구독을 `ScopedDispatcher` 격리 아래 한도 도달 시 무손실(`wake v2`) 자동 전환.
- **비밀 서랍 (`hush=1`)**: 세무·의료·개인 비밀 건은 클라우드 두뇌와 모바일(`/m/api/*`)로 단 1바이트도 유출되지 않고 이 맥의 온디바이스 모델로만 처리됩니다.

### 3. HWP · 엑셀 · 2단 스캔 무손상 문서 커널 (`export_cert/1`)
- HWP 5.0(OLE2 바이너리), HWPX, XLSX, DOCX, PDF, 2단 스캔 PNG OCR을 원문 훼손 없이 색인하고 한국어 NFC 2-gram FTS5로 고속 검색합니다.
- 12-연산 반응형 수업판(`/lens`)은 24순열 교차 검증으로 학생용 화면에 정답이 단 1비트도 새지 않음을 보장합니다.
- M4 무손상 출고(`sallim_export_doc`)는 출처 없는 숫자를 거부하고, 사슬형 검증 증명서(`export_cert/1`)를 발급합니다.

### 4. 자율 웹 · 무마우스 데스크톱 GUI · `.exe` 리패키징 · 자동 동면 VM
- **자율 웹 브라우저 (`sallim_browse`)**: 비영구 `WKWebView`로 검색·클릭·동적 표 추출·증거 PNG 캡처 후 `grade=1` 격리 저장.
- **마우스 비탈취 GUI 제어 (`kordel_app_control`)**: 1순위 `AXUIElement` 백그라운드 조작 + 2순위 Vision 한국어 OCR 폴백, 자체 도장·터미널·키체인·시스템설정은 커널 하드 블록.
- **`.exe` 정적 해부 & 리패키징 (`kordel_install_app`)**: 실행 없이 PE32/PE32+를 정적 분석해 Electron ASAR / Java JAR / .NET CIL 네이티브 전환, 한글 CJK 격리 Wine Bottle, 또는 KVM/WinApps로 라우팅하며 0바이트 완전 제거를 지원합니다.
- **자동 동면 VM 브리지 (`kordel_vm_bridge`)**: 창을 닫으면 QMP `Idle Auto-Pause`로 CPU 점유를 멈추고 재오픈 시 `<1ms` 즉시 재개하며, 비맥 환경 macOS 자동 설치를 EULA 방화벽으로 원천 차단합니다.

### 5. 내 목소리 예약 전화 심부름 3대 안전핀 (`kordel_voice_call`)
- Twilio/Telnyx + ElevenLabs `ulaw_8000` 스트리밍으로 식당·병원·고객센터 예약 전화를 대신 수행합니다.
- **3대 커널 안전핀**: ① 첫마디 AI 고지 강제 및 사칭 원천 차단(`VOICE_IMPERSONATION_FORBIDDEN`) ② 본체 장부 0바이트 격리 무장해제 `CallBrief` ③ 실시간 SSE 자막(`/api/voice-call/events`) 및 `<10ms` 비상 끊기 / 내 번호 즉시 전환.

### 6. 오르카식 백그라운드 Git 코딩 공방 (`kordel_coding_workshop`)
- 일상 대화를 이어가는 동안 백그라운드에서 **Claude Code**·**Codex** 워커들이 `sandbox-exec` 격리 `git worktree`에서 병렬 구현·테스트합니다.
- 워크트리 밖 파일 쓰기와 `~/.ssh` 접근을 macOS 커널 샌드박스로 차단하고, 결정이 필요할 때만 `needs_you` 선택지 카드를 띄우며, `main` 병합과 푸시는 반드시 `R2`/`R3` TOCTOU 도장을 거칩니다.

---

## 한눈에 보는 비교표

| 항목 | **Kordel (코델)** | 일반 CLI 코딩 에이전트 | 셸 우선 자율 에이전트 | 클라우드 화면 클릭 봇 |
| :--- | :---: | :---: | :---: | :---: |
| **결정론 대문 & 1회성 본체 도장** | **지원 (macOS NSAlert + TOCTOU)** | 터미널 확인 수준 | 미지원 (셸 권한 노출) | 미지원 |
| **`SIGKILL` 충돌 시 중복 발송 방지** | **0건 (독립 증인 CAS)** | 해당 없음 | 재시도 중복 위험 | 재시도 중복 위험 |
| **비밀 서랍(`hush=1`) 완전 로컬 격리** | **외부 유출 0바이트** | 수동 관리 | 수동 관리 | 클라우드 전송 필요 |
| **설치 0단계 `$0` 시작 + 로컬 30B + 이어달리기** | **4계층 라우터 + 자동 전환** | 단일 도구 | API 키 필수 | 유료 클라우드 구독 |
| **HWP 5.0 · HWPX · 엑셀 · 2단 OCR & 출고 증명** | **무손상 색인 + `export_cert/1`** | 텍스트 스크립트 | 취약한 스크립트 | 화면 OCR 한정 |
| **무마우스 GUI · `.exe` 리패키징 · 자동 동면 VM** | **AXUI + 정적 PE + `<1ms` VM** | 미지원 | 마우스 탈취 | 마우스 탈취 |
| **예약 전화 3대 안전핀 & 백그라운드 Git 공방** | **모두 커널 통합** | 포그라운드 단일 세션 | 비격리 셸 | 미지원 |

---

## 30초 빠른 실행 가이드

### 사전 준비
- **Apple Silicon Mac (macOS 14 이상)** — macOS 26에서는 내장 무료 온디바이스 `apple-llm` 자동 활성화
- **Python 3.12+** (외부 pip 의존성 0개 — 순수 파이썬 표준 라이브러리 + 네이티브 Swift 헬퍼)
- **Xcode Command Line Tools** (`swiftc`, `codesign`)

```bash
# 1. 저장소 클론
git clone https://github.com/MadTitch/kordel.git
cd kordel

# 2. 네이티브 헬퍼(sallim_native, apple-llm, kordel-vault) & 공식 아이콘 장착 Kordel.app 빌드·서명
./native/build_app.sh

# 3. Kordel 데스크톱 앱 실행 (또는 로컬 마루 서버 실행)
./kordel app
./kordel maru

# 4. 14대 통합 졸업 시험 전체 검증 (94/94 PASS)
./kordel test --skip-live-cli
```

> 기존 `./sallim` 명령은 `./kordel` 호환 래퍼로 유지되며, `X-Kordel-*` / `X-Sallim-*` HTTP 헤더와 `kordelBridge` / `sallimBridge` WKWebView 브리지를 양방향 지원합니다.

---

## 라이선스

**[Apache License, Version 2.0](LICENSE)**
