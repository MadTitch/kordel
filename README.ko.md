<p align="center">
  <img src="docs/assets/promo-bento-ko.png" alt="Kordel 미니멀 봇 채팅 및 4대 구독 두뇌 연결" width="100%" />
</p>

<p align="center">
  <strong><a href="README.md">English</a></strong> · <strong><a href="README.ko.md">한국어</a></strong>
</p>

# Kordel (코델)

**복잡한 일은 AI가 뒤에서, 사람 화면에는 대화와 도장 하나만.**
사이드바·탭·대시보드 패널을 모두 덜어내고, 내 맥의 문서 정리·웹 심부름·백그라운드 음성 메신저·격리 Git 코딩·미디어 라운지까지 단일 로컬 장부 안에서 처리하되 모든 외부 발송은 macOS 네이티브 도장(`Kordel Seal`)으로 최종 확인하는 AI 네이티브 운영 환경입니다.

```bash
git clone https://github.com/MadTitch/kordel.git
cd kordel
./native/build_app.sh && ./kordel app
```

- **지원 환경:** Apple Silicon macOS 14 이상 (macOS 26에서는 내장 온디바이스 `apple-llm` 자동 활성화)
- **런타임:** Python 3.12+ 표준 라이브러리 + 네이티브 Swift 헬퍼 (외부 pip 의존성 0개)
- **커널 검증:** 31종 결정론 MCP 시스템콜 · SQLite SHA-256 해시 사슬 장부 · 19대 졸업 시험 (`123/123` 통과)
- **라이선스:** Apache 2.0

---

## 핵심 설계 철학: 네 개의 AI 두뇌가 함께 검증하고, 실행은 본체 도장 하나로

AI가 뒤에서 다 처리해 주는 운영 환경이라면 사람 화면이 복잡한 대시보드일 이유가 없습니다. Kordel은 순백·고대비 맥 네이티브 사이드바(`오늘` · `메신저` · `라운지` · `코딩 작업실` · 진행 중 목록 + 하단 **`두뇌 여력`** 카드), **Claude · ChatGPT · Gemini · Grok**이 문서 노트처럼 이어서 검증하고 근거는 인라인 칩으로 접어 두는 **합동 대화**, 대화 속 선명한 **본체 도장 카드**, 그리고 간결한 **한 줄 입력 캡슐**로 모든 복잡함을 덜어냈습니다.

동시에 커널 경계에서는 **지능**과 **권한**을 엄격히 분리합니다.

- **결정론 대문과 권한 봉투 (`gate.py`)** — AI 모델에 원시 API 키나 무제한 셸 권한을 넘기지 않습니다. 외부 웹·플러그인·미디어 자료는 `grade=1` (`reference_only`)로 격리되어 검증 사실을 변조하거나 외부 발송을 일으킬 수 없습니다.
- **1회성 본체 네이티브 도장 (`sallim_native seal`)** — 브라우저 JavaScript, AI 도구 호출, 연결된 아이폰 어느 쪽도 `R2`/`R3` 외부 발송을 단독 승인할 수 없습니다. 오직 맥 본체의 네이티브 `NSAlert` 창에서 직접 확인한 1회성 TOCTOU 지문 승인만 통과합니다.
- **독립 증인 SQLite CAS (`witness.py`)** — 이메일, 메신저, 웹훅, 전화 발송 직전 물리적으로 분리된 증인 DB에 원자적 Compare-And-Swap 슬롯을 선점해, 강제 종료(`SIGKILL`) 및 재시도에서도 중복 발송 `0건`을 보장합니다.
- **원문 결속 문서 출고 (`export_cert/1`)** — 요약과 `.hwpx` · `.xlsx` · `.pdf` · `.html` 출고 문서는 출처 없는 숫자를 거부하고, 모든 수치를 색인 원문 근거에 연결한 사슬형 출고 증명서를 발급합니다.

---

## 주요 기능

### 1. 4대 구독(`Claude · GPT · Gemini · Grok`) 3-모드 지능형 오케스트레이션
하나의 모델에 갇히거나 사용량 한도에 멈추지 않습니다. **Claude**, **ChatGPT / GPT**, **Gemini**, **Grok** 구독과 macOS 키체인 API 키, 맥 내장 **Apple Intelligence**, 로컬 오픈 모델(**Muse Glimmer 1.5 30B · Qwen3.5 4B · Gemma 4 E2B**)을 자유롭게 오가며 씁니다.

- **남은 한도 · 리셋일 스마트 페이싱 (`SubscriptionQuotaPacer`)** — 각 구독의 남은 사용량(%)과 초기화까지 남은 일수를 계산해(`pacing_score = remaining_pct / max(reset_in_days, 0.25)`), 여유가 많고 리셋이 임박한 구독부터 자연스럽게 순환 투입합니다.
- **작업별 최적 모델 배정 & `@모델` 자유 전환 (`TaskAffinityRouter`)** — 글쓰기·문서 정리는 **Claude**, 정산·검산·설계는 **GPT**, 대량 문서·시각 확인은 **Gemini**, 아이디어·반론 비평은 **Grok**에 가중치를 부여(`affinity_weight × pacing_score`)합니다. 대화 중 `@claude` · `@gpt` · `@gemini` · `@grok`으로 지목하면 같은 SQLite 장부(`wake v2`) 위에서 끊김 없이 바통을 넘깁니다.
- **3라운드 합동 논의 라운드테이블 (`kordel_roundtable`)** — 입력창의 `합동 논의` 모드나 `@토론`으로 **1라운드 병렬 발제 → 2라운드 교차 비평 → 3라운드 의장 합의 종합**을 수행하고, 논의 과정은 접힘 블록으로 깔끔하게 담아 둡니다.
- **비밀 서랍 (`hush=1`)** — 세무·건강·개인 기밀 작업은 원격 구독 호출 `0건`을 강제하며, 오직 맥 내장 AI와 로컬 모델로만 처리합니다.

### 2. 로컬 퍼스트 통합 메신저 수신함 (`/messages`, `kordel_messenger_hub`) & 핸즈프리 음성 메신저 (`kordel_voice_messenger`)
- **5대 메신저 올인원 로컬 통합 (외부 클라우드 비밀번호 저장 0건):** **카카오톡**(안드로이드 보조기기 `KORDEL1` HMAC 브리지 및 맥 비포커스 AXUIElement/OCR 백그라운드 연동), **인스타그램 DM** · **X DM**(로그인된 내 맥 로컬 브라우저 DOM 스냅샷 정규화 `normalize_web_dm_dom`), **슬랙**, **텔레그램**을 좌측 사이드바(`오늘 · 메신저 · 라운지 · 코딩 작업실`)에서 순백 2단 인박스로 한눈에 봅니다.
- **광고성 알림톡 · 스팸 DM 자동 격리 (`PromoSpamClassifier`):** 카톡 `(광고)`·`무료수신거부` 쿠폰 알림톡과 인스타/X 스캠·홍보 DM을 자동 판별(`is_promo=True`)해 기본 수신함(`전체`, `안 읽음`)에서는 숨기고 **`광고 격리됨`** 탭으로 분리 보관합니다.
- **해외 DM 수신 & 발신 양방향 자동 번역 (`LocaleAutoTranslator`):** 외국어 DM은 말풍선 안에서 자연스러운 한국어로 자동 번역(`원문 보기` 토글 지원)되며, 답장 입력 시 **`영어로 번역 전송`** 토글로 실시간 번역 미리보기(`/api/messages/translate-draft`)를 대조한 뒤 보낼 수 있습니다.
- **채팅방별 맞춤 자동 응답 & 4대 안전 울타리 (`messenger_auto_reply_rule` · `AutoReplySafetyGate`):** 전체 일괄 봇이 아니라 **각 채팅방(대화 상대)마다 개별적으로** `꺼짐(기본값)` · `초안만 준비` · `자동 응답` 모드와 말투(`정중한 존댓말` · `간결한 비즈니스` · `친근한 말투` · `편한 반말`), 방 전용 지침, `상대 언어로 자동 번역 발송` 여부를 설정합니다(`GET/POST /api/messages/auto-reply` 및 `kordel_messenger_hub` `get_auto_reply` / `set_auto_reply` / `trigger_auto_reply`). 금전·계좌·계약 확정·민감 정보 요청이나 다인 단체 채널은 자동 발송을 즉시 중단하고 균일 `1px` **`본체 도장`** 대기(`held_for_seal`)로 승격하며, 광고 알림톡 무응답·쿨다운(`cooldown_sec`)/시간당 한도(`max_per_hour`) 루프 차단·비밀 서랍(`hush=1`) 0바이트 격리·독립 증인 CAS(`auto_reply:<thread_id>:<incoming_msg_id>`) 중복 발송 `0건`을 강제합니다.
- **핸즈프리 음성 브리핑 & 고위험 `본체 도장` 게이트:** `voice_messenger.py`와 통합 메시지 테이블을 공유해 창 포커스 탈취 없이(`activate_app=False`) 안 읽은 메시지를 온디바이스 TTS로 낭독하고 `verbatim` 복창 확인 발송을 지원합니다. 1:1 일상 답장은 `IndependentWitness` SQLite CAS로 중복 없이 1회 전송되며, 단체방·공개 채널·계좌/금액/결제·파일 첨부·미확인 신규 발신자 답장은 자동으로 균일 `1px` **`본체 도장`** 확인 카드로 승격됩니다.

### 3. 통합 네이티브 라운지 & 본문·댓글 양방향 자동 번역 (`kordel_media_lounge`, `/lounge`)
- **다중 커뮤니티·SNS·유튜브 단일 네이티브 타임라인 (`PostNormalizer` · `UnifiedStreamMixer`):** **Threads · 디시인사이드 · X · YouTube · Reddit · Hacker News · TVING · Netflix**의 외부 `<script>`·`<iframe>`·`<ins>`·배너 광고를 100% 걷어 내고(`ads_stripped_count` 표시), 중복 화제글을 병합한 뒤 플랫폼별로 뭉치지 않게 인터리빙(`Threads → 디시인사이드 → X → YouTube → Reddit → TVING`)합니다. 클릭하지 않고 쭉 내리기만 해도 순백(`#FFFFFF`) 코델 카드 안에서 본문 전체·16:9 미디어·베스트 댓글을 한 채널처럼 읽습니다.
- **사용자 언어 기준 본문 + 댓글·대댓글 양방향 자동 번역 (`LocaleAutoTranslator`):** `GET /api/lounge?lang=ko|en|ja|auto`(`Accept-Language` 자동 감지 및 상단 `한국어 / English` 즉시 전환)에 따라 한국어 사용자에게는 영문 X·Reddit·HN 글과 댓글을 자연스러운 한국어로, 해외 영어 사용자에게는 한국어 디시인사이드·Threads·YouTube 글과 댓글을 영어로 자동 변환합니다. SQLite 영속 캐시(`lounge_translation_cache`)로 재조회 `<1ms`를 달성하고 카드별 원클릭 `원문 보기` 토글을 제공합니다.
- **카드 내 유튜브 재생 & 클린 시어터 뷰어 (`/api/lounge/view/<id>`):** 피드 카드 안에서 `youtube-nocookie.com` 영상을 바로 재생하거나 내장 클린 뷰어(`LOUNGE_CLEAN_VIEW_CSS` / `strip_distractions_js`)로 확대해 추천 사이드바·쇼츠·광고 없이 **딱 16:9 플레이어와 스팸 제거·번역 댓글만** 볼 수 있습니다. 모든 외부 자료는 `grade=1` (`reference_only`)로 격리합니다.

### 4. 문서 무손상 커널 · 자율 웹 · 무마우스 GUI · `.exe` 설치 · 예약 전화 · 격리 Git 코딩
- **HWP 5.0 · HWPX · XLSX · DOCX · PDF · 2단 OCR** 무손상 색인과 한국어 FTS5 고속 검색, 반응형 검증 보드(`/lens`), M4 증명서 출고(`export_cert/1`).
- 자율 웹(`sallim_browse`), 무마우스 GUI(`kordel_app_control`), `.exe` 정적 해부 설치(`kordel_install_app`), 자동 동면 VM(`kordel_vm_bridge`), AI 고지 예약 전화(`kordel_voice_call`), `sandbox-exec` 격리 Git 코딩 작업방(`kordel_coding_workshop`).

---

## 실제 구동 화면

*실제 기동 중인 `MaruServer`, `/messages`, `/brains`, `MobileCompanionServer`, `/lounge`에서 직접 촬영한 화면입니다.*

| 합동 대화 · 두뇌 여력 (`/`) | 통합 메신저 수신함 (`/messages`) |
| :---: | :---: |
| <img src="docs/assets/live-01-workspace.png" alt="Kordel 합동 대화 워크스페이스" width="100%" /> | <img src="docs/assets/live-06-messenger.png" alt="Kordel 5대 메신저 로컬 통합 수신함 및 양방향 자동 번역" width="100%" /> |
| **4대 구독 두뇌 연결 (`/brains`)** | **통합 타임라인 & 양방향 자동 번역 (`/lounge`)** |
| <img src="docs/assets/live-02-brains.png" alt="Kordel 4대 구독 두뇌 연결" width="100%" /> | <img src="docs/assets/live-04-lounge.png" alt="Kordel 다중 플랫폼 통합 타임라인 및 양방향 자동 번역 라운지" width="100%" /> |
| **내장 클린 뷰어 · 영상 + 번역 댓글만** | **아이폰 동반 화면 (`M3` 1회용 QR 연결)** |
| <img src="docs/assets/live-05-lounge-player.png" alt="Kordel 내장 클린 브라우저 뷰어 — 영상과 번역 댓글만" width="100%" /> | <img src="docs/assets/live-03-mobile.png" alt="Kordel 모바일 동반 화면" width="320" /> |

---

## 빌드 및 검증

```bash
# 네이티브 Swift 헬퍼 및 서명된 dist/Kordel.app 번들 빌드
./native/build.sh && ./native/build_app.sh
codesign --verify --deep --strict dist/Kordel.app

# 데스크톱 앱 실행 또는 로컬 서버 실행
./kordel app
./kordel maru

# 19대 통합 졸업 시험 전체 검증 (123/123 체크)
./kordel test --skip-live-cli
```

---

## 31종 결정론 MCP 시스템콜

| 분류 | 시스템콜 |
| :--- | :--- |
| **코어 장부 · 대문 (12)** | `sallim_wake`, `sallim_take`, `sallim_find`, `sallim_open`, `sallim_claim`, `sallim_fix`, `sallim_op_propose`, `sallim_publish`, `sallim_effect_propose`, `sallim_ask`, `sallim_note`, `sallim_finish` |
| **문서 · 시각 · 웹 (10)** | `sallim_docs`, `sallim_read`, `sallim_open_batch`, `sallim_table`, `sallim_match`, `sallim_reindex`, `sallim_look`, `sallim_scout_web`, `sallim_export_doc`, `sallim_browse` |
| **OS · 음성 · 메신저 · 멀티모델 · 라운지 (9)** | `kordel_app_control`, `kordel_voice_call`, `kordel_install_app`, `kordel_coding_workshop`, `kordel_vm_bridge`, `kordel_voice_messenger`, `kordel_roundtable`, `kordel_media_lounge`, `kordel_messenger_hub` |

## 라이선스

[Apache License, Version 2.0](LICENSE)
