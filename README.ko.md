<p align="center">
  <img src="docs/assets/promo-bento-ko.png" alt="Kordel 워크스페이스 및 두뇌 연결 센터" width="100%" />
</p>

<p align="center">
  <strong><a href="README.md">English</a></strong> · <strong><a href="README.ko.md">한국어</a></strong>
</p>

# Kordel (코델)

내 맥의 문서, 웹 심부름, 백그라운드 음성 메신저, 격리 Git 코딩 작업방을 단일 로컬 장부 안에서 통합 실행하고, 모든 외부 발송은 macOS 네이티브 도장(`Kordel Seal`)으로 최종 확인하는 개인용 AI 운영 환경입니다.

```bash
git clone https://github.com/MadTitch/kordel.git
cd kordel
./native/build_app.sh && ./kordel app
```

- **지원 환경:** Apple Silicon macOS 14 이상 (macOS 26에서는 내장 온디바이스 `apple-llm` 자동 활성화)
- **런타임:** Python 3.12+ 표준 라이브러리 + 네이티브 Swift 헬퍼 (외부 pip 의존성 0개)
- **커널 검증:** 28종 결정론 MCP 시스템콜 · SQLite SHA-256 해시 사슬 장부 · 15대 졸업 시험 (`99/99` 통과)
- **라이선스:** Apache 2.0

---

## 핵심 아키텍처

일반적인 자율 에이전트는 모델 지능과 시스템 권한을 분리하지 않아, 문서나 웹페이지의 간접 프롬프트 인젝션으로 자격증명이 유출되거나 장애 재시도 중 중복 발송이 발생할 수 있습니다.

Kordel은 커널 경계에서 **지능**과 **권한**을 분리합니다.

- **결정론 대문과 권한 봉투 (`gate.py`)** — AI 모델에 원시 API 키나 무제한 셸 권한을 넘기지 않습니다. 외부 웹·플러그인 자료는 읽기 전용 참고 등급으로 격리되어 검증 사실을 변조하거나 외부 발송을 일으킬 수 없습니다.
- **1회성 본체 네이티브 도장 (`sallim_native seal`)** — 브라우저 JavaScript, AI 도구 호출, 연결된 아이폰 어느 쪽도 `R2`/`R3` 외부 발송을 단독 승인할 수 없습니다. 오직 맥 본체의 네이티브 `NSAlert` 창에서 직접 확인한 1회성 TOCTOU 지문 승인만 통과합니다.
- **독립 증인 SQLite CAS (`witness.py`)** — 이메일, 메신저, 웹훅, 전화 발송 직전 물리적으로 분리된 증인 DB에 원자적 Compare-And-Swap 슬롯을 선점해, 강제 종료(`SIGKILL`) 및 재시도에서도 중복 발송 `0건`을 보장합니다.
- **원문 결속 문서 출고 (`export_cert/1`)** — 요약과 `.hwpx` · `.xlsx` · `.pdf` · `.html` 출고 문서는 출처 없는 숫자를 거부하고, 모든 수치를 색인 원문 근거에 연결한 사슬형 출고 증명서를 발급합니다.

---

## 주요 기능

### 1. 백그라운드 핸즈프리 음성 메신저 (`kordel_voice_messenger`)
- **창 무노출 입출력:** 카카오톡(안드로이드 보조기기 `KORDEL1` HMAC 브리지 및 맥 비포커스 백그라운드 어댑터), 슬랙, 텔레그램 메시지를 화면에 창을 띄우거나 포커스를 빼앗지 않고 백그라운드에서 주고받습니다.
- **온디바이스 음성 낭독:** `꺼짐` · `발신자 안내` · `바로 읽기` 3모드와 허용 방·음소거 방·방해금지 필터를 지원하며, 최근 수신 대화 문맥(`active_reply_target`, 180초)을 유지해 "그 사람한테 답장해"만으로 대상을 정확히 찾습니다.
- **말한 그대로(`verbatim`) 보존 & 귀로 듣는 복창 확답:** 기본 모드에서 호출 명령어만 분리하고 사용자가 말한 문장을 고치지 않은 채 원형 그대로 보존합니다. 전송 직전 온디바이스 TTS가 `"{수신자}({채널})에게 ‘{본문}’라고 보낼까요?"`를 복창하고 30초 1회성 SHA-256 확인을 생성합니다.
- **부정어 최우선 차단 & 고위험 R3 도장 승격:** `"아니 보내지 마"`, `"취소"`, `"잠깐"` 등 부정어가 포함되면 긍정어가 섞여 있어도 즉시 취소합니다. 계좌·카드·인증번호(OTP)·금전 송금이나 대규모 단체방(`10명 이상`)·미검증 대상은 음성만으로 보내지 않고 본체 R3 도장 결재로 자동 승격합니다.

### 2. 문서 무손상 커널과 인터랙티브 보드
- **HWP 5.0**, **HWPX**, **XLSX**, **DOCX**, **PDF**, 2단 스캔 OCR 문서를 원본 파일 훼손 없이 색인하고 한국어 NFC 2-gram FTS5로 고속 검색합니다.
- 12-연산 반응형 인터랙티브 보드(`/lens`, 작성자 보기 · 공유용 보기)는 24순열 교차 검증으로 공유용 화면에 기준 순서 정보가 새지 않음을 보장합니다.
- M4 출고(`sallim_export_doc`)는 독립 수식 재계산과 출고 증명서(`export_cert/1`)를 함께 생성합니다.

### 3. 설치 0단계 4계층 두뇌와 비밀 서랍 (`hush=1`)
- **Tier 1 (macOS 26 내장 모델):** 별도 설치나 API 키 없이 온디바이스 `apple-llm`으로 즉시 시작합니다.
- **Tier 2 (로컬 오픈 모델):** RAM과 남은 저장공간을 자동 확인해 **Muse Glimmer 1.5 30B (Q4_K_M)**, **Qwen3.5 4B**, **Gemma 4 E2B**를 원클릭으로 설치합니다(공간 부족 시 자동 보호).
- **Tier 3 (앱 내 계정 연결):** OAuth 2.0 PKCE와 API 키를 macOS 키체인(`app.kordel.credentials`)에만 저장합니다.
- **Tier 4 (구독 이어달리기):** 이미 쓰는 **Claude** · **Codex** 구독을 한도 도달 시 `wake v2` 인수인계표로 자동 전환합니다.
- **비밀 서랍 (`hush=1`):** 세무·건강·개인 기밀 작업은 클라우드 두뇌와 모바일로 전송되지 않고 이 맥에서만 처리됩니다.

### 4. 자율 웹 · 무마우스 GUI · `.exe` 리패키징 · 예약 전화 · 격리 Git 코딩 작업방
- **자율 웹 브라우저 (`sallim_browse`):** 비영구 `WKWebView`로 검색·표 추출·증거 스크린샷을 남기며, 사람 확인(CAPTCHA) 감지 시 즉시 중단하고 최종 제출 전 본체 도장을 요구합니다.
- **무마우스 데스크톱 제어 (`kordel_app_control`):** `AXUIElement` + Vision OCR로 커서를 빼앗지 않고 백그라운드 조작하며, 자체 도장·터미널·키체인·시스템설정은 커널에서 차단합니다.
- **`.exe` 정적 해부 설치 (`kordel_install_app`):** 실행 없이 PE32/PE32+를 정적 분석해 네이티브 전환·한글 격리 Wine Bottle·KVM/WinApps로 배치하고 `0바이트` 완전 제거를 지원합니다.
- **자동 동면 VM 브리지 (`kordel_vm_bridge`):** 창을 닫으면 QMP로 자동 동면하고 재오픈 시 `<1ms`로 복귀합니다.
- **예약 전화 심부름 (`kordel_voice_call`):** 첫마디 AI 비서 고지 강제, 장부 격리 `CallBrief`, 실시간 SSE 자막, `<10ms` 비상 끊기 및 내 번호 즉시 전환을 제공합니다.
- **격리 Git 코딩 작업방 (`kordel_coding_workshop`):** 대화하는 동안 백그라운드 `sandbox-exec` 격리 워크트리에서 Claude Code·Codex 워커가 병렬 구현·테스트하고, `main` 병합 전 본체 도장을 거칩니다.

---

## 실제 구동 화면

*실제 기동 중인 `MaruServer`, `MobileCompanionServer`, `/brains`, `/lens`에서 직접 촬영한 화면입니다.*

| 오늘 작업 화면 (`오늘 · 한 장`) | 두뇌 연결 센터 (`/brains`) |
| :---: | :---: |
| <img src="docs/assets/live-01-workspace.png" alt="Kordel 작업 화면" width="100%" /> | <img src="docs/assets/live-02-brain-center.png" alt="Kordel 두뇌 연결 센터" width="100%" /> |
| **아이폰 동반 화면 (`M3` 1회용 QR 연결)** | **문서 근거 및 인터랙티브 보드 (`문서와 출처 · 한 판`)** |
| <img src="docs/assets/live-03-mobile-companion.png" alt="Kordel 모바일 동반 화면" width="380" /> | <img src="docs/assets/live-04-interactive-board.png" alt="Kordel 문서 근거 및 인터랙티브 보드" width="100%" /> |

---

## 빌드 및 검증

```bash
# 네이티브 Swift 헬퍼 및 서명된 dist/Kordel.app 번들 빌드
./native/build.sh && ./native/build_app.sh
codesign --verify --deep --strict dist/Kordel.app

# 데스크톱 앱 실행 또는 로컬 서버 실행
./kordel app
./kordel maru

# 15대 통합 졸업 시험 전체 검증 (99/99 체크)
./kordel test --skip-live-cli
```

---

## 28종 결정론 MCP 시스템콜

| 분류 | 시스템콜 |
| :--- | :--- |
| **코어 장부 · 대문 (12)** | `sallim_wake`, `sallim_take`, `sallim_find`, `sallim_open`, `sallim_claim`, `sallim_fix`, `sallim_op_propose`, `sallim_publish`, `sallim_effect_propose`, `sallim_ask`, `sallim_note`, `sallim_finish` |
| **문서 · 시각 · 웹 (10)** | `sallim_docs`, `sallim_read`, `sallim_open_batch`, `sallim_table`, `sallim_match`, `sallim_reindex`, `sallim_look`, `sallim_scout_web`, `sallim_export_doc`, `sallim_browse` |
| **OS · 음성 확장 (6)** | `kordel_app_control`, `kordel_voice_call`, `kordel_install_app`, `kordel_coding_workshop`, `kordel_vm_bridge`, `kordel_voice_messenger` |

## 라이선스

[Apache License, Version 2.0](LICENSE)
