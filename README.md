<p align="center">
  <img src="docs/assets/promo-hero-en.png" alt="Kordel minimalist AI-native macOS chat and mobile companion" width="100%" />
</p>

<p align="center">
  <strong><a href="README.md">English</a></strong> · <strong><a href="README.ko.md">한국어</a></strong>
</p>

# Kordel

A calm, local-first macOS AI environment with **zero dashboard clutter** — AI runs in the background across your documents, web errands, voice messages, coding worktrees, and media feeds, while a deterministic kernel holds credentials and every external send waits for one native macOS Seal.

```bash
git clone https://github.com/MadTitch/kordel.git
cd kordel
./native/build_app.sh && ./kordel app
```

- **Platform:** Apple Silicon macOS 14+ (macOS 26 unlocks built-in on-device `apple-llm`)
- **Runtime:** Python 3.12+ standard library + native Swift helpers (zero third-party pip packages)
- **Kernel:** 31 deterministic MCP syscalls · SQLite SHA-256 hash-chained ledger · 19 graduation test suites (`123/123` passing)
- **License:** Apache 2.0

---

## Core Philosophy: Calm Mac-Native Collaboration + One Native Seal

When AI handles documents, errands, coding, and feeds in the background, the human screen shouldn't look like an airplane cockpit. Kordel pairs a **crisp pure-white high-contrast Mac-native sidebar** (`오늘` · `메신저` · `라운지` · `코딩 작업실` · active threads + one compact **`두뇌 여력` capacity card**) with an **editorial multi-brain conversation stream** where **Claude, ChatGPT, Gemini, and Grok** cross-check each other with quiet inline provenance chips, a clean **inline native macOS Seal card**, and a **single-line input capsule**.

At the kernel boundary, reasoning and authority stay strictly separated:

- **Deterministic gate & scoped envelopes (`gate.py`)** — Models never receive raw credentials, unrestricted shell access, or ambient write authority. External web, plugin, and media content stay isolated at `grade=1` (`reference_only`).
- **One-time native macOS Seal (`sallim_native seal`)** — Browser JavaScript, MCP tool calls, and paired mobile devices cannot approve `R2`/`R3` external effects. Only a physical click on the native macOS `NSAlert` dialog on the host Mac produces a single-use TOCTOU digest approval.
- **Independent Witness CAS (`witness.py`)** — Every outbound message, email, webhook, or phone call reserves an atomic Compare-And-Swap slot in a physically separate SQLite witness store before execution. Duplicate sends under `SIGKILL` crash-recovery loops are `0`.
- **Provenance-anchored documents (`export_cert/1`)** — Summaries and exported `.hwpx`, `.xlsx`, `.pdf`, and `.html` files disallow unanchored literal numbers and ship with chained export certificates.

---

## Overview

<p align="center">
  <img src="docs/assets/promo-bento-en.png" alt="Kordel minimalist chat and 4-provider brain connection center" width="100%" />
</p>

### 1. 4-Provider Subscription Relay & 3-Mode Fluid Orchestration (`Claude · GPT · Gemini · Grok`)
Never get locked into a single model or stopped by a rate limit. Connect **Claude**, **ChatGPT / GPT**, **Gemini**, and **Grok** (CLI subscriptions, ChatGPT OAuth PKCE, or macOS Keychain API keys) alongside built-in on-device **Apple Intelligence** and local models (**Muse Glimmer 1.5 30B**, **Qwen3.5 4B**, **Gemma 4 E2B**):

- **Smart Quota & Reset-Day Pacing (`SubscriptionQuotaPacer`)** — Tracks remaining quota (%) and days until reset (`pacing_score = remaining_pct / max(reset_in_days, 0.25)`), automatically rotating across subscriptions and cooling down hit limits cleanly.
- **Task-Affinity Routing & `@model` Fluid Handoff (`TaskAffinityRouter`)** — Automatically favors **Claude** for writing/structure, **GPT** for accounting/logic/architecture verification, **Gemini** for visual/long-document synthesis, and **Grok** for brainstorming/red-teaming (`affinity_weight × pacing_score`). Mention `@claude`, `@gpt`, `@gemini`, or `@grok` mid-thread to switch models seamlessly over the same SQLite `wake v2` ledger.
- **3-Round Multi-Model Roundtable (`kordel_roundtable`)** — Toggle **Roundtable (`합동 논의`)** or type `@토론` to run **Round 1 (parallel proposals)** → **Round 2 (cross-critique)** → **Round 3 (chair consensus)**, displayed cleanly with a collapsed debate transcript.
- **Secret Drawer (`hush=1`)** — Sensitive tax, medical, and private matters enforce zero cloud egress (`remote_calls=0`), staying strictly on built-in macOS or local on-device models.

### 2. Local-First Unified Messenger Hub (`/messages`, `kordel_messenger_hub`) & Hands-Free Voice Messenger (`kordel_voice_messenger`)
- **5-Platform All-in-One Local Inbox (Zero Cloud Passwords):** Brings **KakaoTalk** (Android companion `KORDEL1` HMAC bridge + non-activating macOS AXUIElement/OCR background bridge), **Instagram DM** & **X DM** (local logged-in browser DOM snapshot normalizer `normalize_web_dm_dom`, zero unofficial cloud bot APIs), **Slack**, and **Telegram** into one pure-white two-pane inbox right from the main sidebar (`오늘 · 메신저 · 라운지 · 코딩 작업실`).
- **Automatic Promo & Spam Quarantine (`PromoSpamClassifier`):** Detects KakaoTalk `(광고)` / `무료수신거부` coupon alimtalk and Instagram/X scam DMs (`is_promo=True`), hiding them from `All` / `Unread` and isolating them in the `Quarantined Ads` tab so only real human conversations surface.
- **Bidirectional Inbound & Outbound Auto-Translation (`LocaleAutoTranslator`):** Translates foreign DMs in real time inside message bubbles with one-click `Show original` comparison, and provides live side-by-side outbound reply translation preview (`/api/messages/translate-draft`) before sending.
- **Per-Room Custom Auto-Reply & 4 Safety Fences (`messenger_auto_reply_rule` · `AutoReplySafetyGate`):** Instead of a risky global bot, configure **each chat thread individually** (`Off` default · `Draft Only` · `Auto-Reply`) with per-room tone (`Polite` · `Business` · `Friendly` · `Casual`), custom room instructions, and bilingual reply translation (`GET/POST /api/messages/auto-reply` and `kordel_messenger_hub` `get_auto_reply` / `set_auto_reply` / `trigger_auto_reply`). Protected by 4 deterministic fences: (1) financial, contract, or sensitive requests automatically pause as `held_for_seal` (`Native Seal`), (2) multi-member group channels never blindly broadcast, (3) promo/spam threads stay silent and `cooldown_sec` / `max_per_hour` halt ping-pong loops, and (4) `hush=1` secret drawers remain 0-byte isolated while `IndependentWitness` CAS (`auto_reply:<thread_id>:<incoming_msg_id>`) guarantees `0` duplicate auto-replies.
- **Hands-Free Voice Briefing & High-Risk Native Seal Gate:** Directly shares the unified inbox with `voice_messenger.py` (on-device macOS TTS briefings + `verbatim` voice read-back confirmation with `activate_app=False`). Routine verified 1:1 replies dispatch via atomic `IndependentWitness` SQLite CAS (`0` duplicate sends), while group channels, financial/payment content, attachments, or unverified senders automatically pause for a uniform `1px` **Native Seal** confirmation card.

### 3. Kordel Media & Community Lounge (`kordel_media_lounge`, `/lounge`)
- **Single Native Interleaved Timeline Stream (`PostNormalizer` · `UnifiedStreamMixer`):** Pulls clean post bodies, 16:9 media stills, and top comments from **Threads**, **DCInside** (`디시인사이드`), **X**, **YouTube**, **Reddit**, **Hacker News**, **TVING**, and **Netflix** into one pure-white Kordel timeline — stripping external `<script>`, `<iframe>`, `<ins>`, and ad banners (`ads_stripped_count`), merging duplicate trending topics across communities, and interleaving platforms continuously (`Threads → DCInside → X → YouTube → Reddit → TVING`) so you scroll and read everything natively without clicking away.
- **Bidirectional Post & Comment Auto-Translation (`LocaleAutoTranslator`):** Automatically detects the user's locale (`GET /api/lounge?lang=ko|en|ja|auto` via `Accept-Language` or one-click header toggle) and translates titles, full body paragraphs, and **all nested comments & replies** (`ko ↔ en ↔ ja`) through a sub-millisecond SQLite translation cache (`lounge_translation_cache`) with per-card `Show original` toggles.
- **Inline Play & Distraction-Free Clean Theater Viewer (`/api/lounge/view/<id>`):** Play YouTube videos inline inside feed cards (`youtube-nocookie.com` whitelist) or open the built-in Clean Theater Viewer (`WKWebView` cosmetic filter `LOUNGE_CLEAN_VIEW_CSS` / `strip_distractions_js`) that blocks recommendation sidebars (`#secondary`, `#related`), Shorts shelves, headers, ads, and autoplay traps — leaving strictly **Video + Spam-Filtered Translated Comments**, while paid OTT items preserve DRM-respecting official `watch_deeplink` buttons. All external content stays isolated at `grade=1` (`reference_only`).

### 4. Lossless Document Kernel, Web, Desktop GUI, `.exe` Repackager, Phone & Coding Workshop
- **Lossless Document Kernel & Evidence Board:** Non-destructive ingestion of **HWP 5.0**, **HWPX**, **XLSX**, **DOCX**, **PDF**, and 2-column OCR scans with Korean NFC 2-gram FTS5 search (`< 2.5 ms`), reactive interactive boards (`/lens`), and verified `export_cert/1` exports.
- **Autonomous Browser (`sallim_browse`), Background GUI (`kordel_app_control`), `.exe` Repackager (`kordel_install_app`), Idle-Pause VM (`kordel_vm_bridge`), Phone Concierge (`kordel_voice_call`), and Sandboxed Git Coding Workshop (`kordel_coding_workshop`).**

---

## Live Screenshots

*Captured directly from live running `MaruServer`, `/messages`, `/brains`, `MobileCompanionServer`, and `/lounge` instances.*

| Multi-Brain Workspace & Capacity (`/`) | Unified Messenger Hub (`/messages`) |
| :---: | :---: |
| <img src="docs/assets/live-01-workspace.png" alt="Kordel Mac-Native Multi-Brain Workspace" width="100%" /> | <img src="docs/assets/live-06-messenger.png" alt="Kordel Local-First Unified Messenger Hub with Bidirectional Auto-Translation" width="100%" /> |
| **4-Provider Brain Center (`/brains`)** | **Kordel Unified Timeline & Auto-Translate (`/lounge`)** |
| <img src="docs/assets/live-02-brains.png" alt="Kordel 4-Provider Brain Connection Center" width="100%" /> | <img src="docs/assets/live-04-lounge.png" alt="Kordel Unified Native Timeline Stream with Bidirectional Auto-Translation" width="100%" /> |
| **Clean Theater Viewer · Video + Translated Comments** | **Mobile Companion (`M3` QR Pairing)** |
| <img src="docs/assets/live-05-lounge-player.png" alt="Kordel Built-in Clean Browser Viewer — Video and Translated Comments Only" width="100%" /> | <img src="docs/assets/live-03-mobile.png" alt="Kordel Mobile Companion" width="320" /> |

---

## Build & Verification

```bash
# Build native Swift helpers (sallim_native, apple-llm, kordel-vault) and signed dist/Kordel.app
./native/build.sh && ./native/build_app.sh
codesign --verify --deep --strict dist/Kordel.app

# Launch the macOS desktop app or local Maru server (127.0.0.1 + 256-bit session token)
./kordel app
./kordel maru

# Run all 19 deterministic graduation test suites (123/123 checks)
./kordel test --skip-live-cli
```

---

## 31 Deterministic MCP Syscalls

| Category | Syscalls |
| :--- | :--- |
| **Core Ledger & Gate (12)** | `sallim_wake`, `sallim_take`, `sallim_find`, `sallim_open`, `sallim_claim`, `sallim_fix`, `sallim_op_propose`, `sallim_publish`, `sallim_effect_propose`, `sallim_ask`, `sallim_note`, `sallim_finish` |
| **Document, Visual & Web (10)** | `sallim_docs`, `sallim_read`, `sallim_open_batch`, `sallim_table`, `sallim_match`, `sallim_reindex`, `sallim_look`, `sallim_scout_web`, `sallim_export_doc`, `sallim_browse` |
| **OS, Voice, Messenger, Multi-Brain & Lounge (9)** | `kordel_app_control`, `kordel_voice_call`, `kordel_install_app`, `kordel_coding_workshop`, `kordel_vm_bridge`, `kordel_voice_messenger`, `kordel_roundtable`, `kordel_media_lounge`, `kordel_messenger_hub` |

## License

[Apache License, Version 2.0](LICENSE)
