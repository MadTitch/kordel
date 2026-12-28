<p align="center">
  <img src="docs/assets/promo-hero-en.png" alt="Kordel local-first macOS workspace and mobile companion" width="100%" />
</p>

<p align="center">
  <strong><a href="README.md">English</a></strong> · <strong><a href="README.ko.md">한국어</a></strong>
</p>

# Kordel

A local-first macOS operating environment where AI works on your documents, web errands, background voice messages, and Git coding worktrees while a deterministic kernel holds credentials and every external send waits for a native macOS Seal.

```bash
git clone https://github.com/MadTitch/kordel.git
cd kordel
./native/build_app.sh && ./kordel app
```

- **Platform:** Apple Silicon macOS 14+ (macOS 26 unlocks built-in on-device `apple-llm`)
- **Runtime:** Python 3.12+ standard library + native Swift helpers (zero third-party pip packages)
- **Kernel:** 28 deterministic MCP syscalls · SQLite SHA-256 hash-chained ledger · 15 graduation test suites (`99/99` passing)
- **License:** Apache 2.0

---

## Core Design

Most autonomous agents bundle intelligence and system authority together. One indirect prompt injection in a PDF or webpage can leak credentials, overwrite local files, or trigger duplicate sends during retries.

Kordel separates model reasoning from execution authority at the kernel boundary:

- **Deterministic gate and scoped envelopes (`gate.py`)** — Models never receive raw credentials, unrestricted shell access, or ambient write authority. Every task runs inside a frozen envelope. External web and plugin data are isolated at read-only reference grade and cannot alter verified facts or trigger sends.
- **One-time native macOS Seal (`sallim_native seal`)** — Browser JavaScript, MCP tool calls, and paired mobile devices cannot approve `R2`/`R3` external effects. Only a physical click on the native macOS `NSAlert` dialog on the host Mac produces a single-use TOCTOU digest approval.
- **Independent Witness CAS (`witness.py`)** — Every outbound email, messenger reply, webhook, or phone call reserves a Compare-And-Swap slot in a physically separate SQLite witness store before execution. Duplicate sends under `SIGKILL` crash-recovery loops are `0`.
- **Provenance-anchored documents (`export_cert/1`)** — Summaries and exported `.hwpx`, `.xlsx`, `.pdf`, and `.html` files disallow unanchored literal numbers. Every figure binds to an indexed source anchor and ships with a chained export certificate.

---

## Overview

<p align="center">
  <img src="docs/assets/promo-bento-en.png" alt="Kordel workspace, evidence board, and brain connection center" width="100%" />
</p>

### 1. Lossless Document Kernel & Interactive Boards
- Non-destructive ingestion of **HWP 5.0**, **HWPX**, **XLSX**, **DOCX**, **PDF**, and 2-column OCR scans with Korean NFC 2-gram FTS5 search (`< 2 ms` average).
- 12-operation reactive interactive boards (`/lens`, author and reader modes) verified across all 24 permutations for zero answer leakage in shared reader views.
- Verified multi-format export (`sallim_export_doc`) with independent formula recomputation and chained `export_cert/1` receipts.

### 2. Hands-Free Background Voice Messenger (`kordel_voice_messenger`)
- Reads incoming **KakaoTalk** (Android companion `KORDEL1` HMAC bridge or non-activating macOS background adapter), **Slack**, and **Telegram** messages aloud via on-device macOS TTS without popping windows or stealing focus (`activate_app=False`).
- Supports `off`, `announce_sender`, and `read_aloud` modes with `allowed_rooms`, `muted_rooms`, `dnd` filters, and a 180-second `active_reply_target` context.
- Default `verbatim` dictation strips only command framing and preserves your exact spoken words. Before sending, on-device TTS reads back the recipient, channel, and exact body with a 30-second single-use SHA-256 challenge.
- **Negative-first cancellation:** any negative phrase (`"아니 보내지 마"`, `"취소"`, `"잠깐"`, `"cancel"`) immediately aborts even if affirmative words appear in the same utterance.
- **Automatic R3 Seal escalation:** messages containing bank accounts, card numbers, OTPs, money transfers, unverified recipients, or large group chats (`>= 10` members) cannot be sent by voice alone and automatically escalate to a native macOS Seal card.
- **Exactly-once delivery:** atomic challenge consumption plus physically separate `IndependentWitness` SQLite CAS prevents duplicate sends under concurrency or replay.

### 3. Zero-CLI 4-Tier Brains & Secret Drawer (`hush=1`)
- **Tier 1 (macOS 26 built-in):** On-device `apple-llm` (`FoundationModels`) with zero downloads, zero API keys, and zero network egress.
- **Tier 2 (Local models):** Hardware-aware one-click presets for **Muse Glimmer 1.5 30B (Q4_K_M)**, **Qwen3.5 4B**, and **Gemma 4 E2B** with automatic disk-space guard (`DISK_SPACE_INSUFFICIENT`).
- **Tier 3 (Keychain accounts):** In-app OAuth 2.0 PKCE and API key linking stored exclusively in macOS Keychain (`app.kordel.credentials`).
- **Tier 4 (Subscription relay):** Automatic **Claude ↔ Codex** handoff via `wake v2` receipts inside `ScopedDispatcher` isolation.
- **Secret Drawer (`hush=1`):** Sensitive matters (tax, medical, private notes) never leave the host Mac to cloud brains or paired mobile companions.

### 4. Web, Desktop GUI, `.exe` Repackager, Voice Calls & Coding Workshop
- **Autonomous browser (`sallim_browse`):** Ephemeral `WKWebView` with screenshot evidence, automatic pause on CAPTCHA/Turnstile, and Seal gating before any form submission.
- **Background desktop control (`kordel_app_control`):** `AXUIElement` + Vision OCR control that never moves your cursor and hard-blocks self-seal, Terminal, Keychain, and System Settings.
- **Static `.exe` repackager (`kordel_install_app`):** Non-executing PE32/PE32+ inspection routing to native Electron/JVM/.NET packaging, isolated CJK Wine bottles, or KVM/WinApps with zero-byte clean removal.
- **Idle auto-pause VM bridge (`kordel_vm_bridge`):** QMP auto-pause on window close with sub-millisecond resume and strict non-Mac macOS EULA firewall.
- **Phone concierge (`kordel_voice_call`):** Twilio/Telnyx + ElevenLabs `ulaw_8000` calls with hardcoded first-sentence AI disclosure, ledger-isolated `CallBrief`, live SSE captions, and emergency kill/transfer.
- **Background coding workshop (`kordel_coding_workshop`):** Parallel Claude Code and Codex workers in `sandbox-exec`-isolated Git worktrees with `needs_you` decision prompts and TOCTOU-sealed merges.

---

## Live Screenshots

*Captured directly from live running `MaruServer`, `MobileCompanionServer`, `/brains`, and `/lens` instances.*

| Workspace (`오늘 · 한 장`) | Brain Connection Center (`/brains`) |
| :---: | :---: |
| <img src="docs/assets/live-01-workspace.png" alt="Kordel Live Workspace" width="100%" /> | <img src="docs/assets/live-02-brain-center.png" alt="Kordel Brain Connection Center" width="100%" /> |
| **Mobile Companion (`M3` QR Pairing)** | **Evidence & Interactive Board (`문서와 출처 · 한 판`)** |
| <img src="docs/assets/live-03-mobile-companion.png" alt="Kordel Mobile Companion" width="380" /> | <img src="docs/assets/live-04-interactive-board.png" alt="Kordel Evidence and Interactive Board" width="100%" /> |

---

## Build & Verification

```bash
# Build native Swift helpers (sallim_native, apple-llm, kordel-vault) and signed dist/Kordel.app
./native/build.sh && ./native/build_app.sh
codesign --verify --deep --strict dist/Kordel.app

# Launch the macOS desktop app or local Maru server (127.0.0.1 + 256-bit session token)
./kordel app
./kordel maru

# Run all 15 deterministic graduation test suites (99/99 checks)
./kordel test --skip-live-cli
```

---

## Architecture & 28 MCP Syscalls

```mermaid
flowchart TB
    subgraph UI["Surfaces (No Direct Authority)"]
        APP["Kordel.app (WKWebView + On-Device Voice)"]
        MARU["Local Workspace (127.0.0.1 + CSRF)"]
        MOB["Mobile Companion (1-Time QR · Read & Request Seal)"]
    end

    subgraph BRAINS["4-Tier Brain Router (kordel_brains/)"]
        T1["Tier 1: macOS 26 apple-llm (On-Device)"]
        T2["Tier 2: Local MLX/Ollama (Muse Glimmer 30B · Qwen3.5 4B)"]
        T3["Tier 3: Keychain OAuth / API"]
        T4["Tier 4: Claude ↔ Codex Quota Relay"]
    end

    subgraph KERNEL["Deterministic Kernel (28 MCP Syscalls)"]
        GATE["Gate & Frozen Envelopes (hush=1 Airgap)"]
        LEDGER["SQLite SHA-256 Hash-Chained Ledger + FTS5"]
        SEAL["Native macOS Seal (NSAlert · TOCTOU Digest)"]
        WITNESS["Independent Witness SQLite CAS"]
    end

    subgraph ENGINES["Execution Engines"]
        DOCS["M4 Lossless Docs + export_cert/1"]
        VMSG["Hands-Free Background Voice Messenger"]
        GUI["Browser · AXUI+OCR GUI · .exe Repackager · Idle-Pause VM"]
        SHOP["Phone Concierge · Sandboxed Git Coding Workshop"]
    end

    UI --> BRAINS
    BRAINS -->|"28 JSON-RPC Syscalls"| GATE
    GATE <--> LEDGER
    GATE -->|"R2/R3 Proposals"| SEAL
    SEAL -->|"1-Time Physical Approval"| WITNESS
    WITNESS --> ENGINES
```

| Category | Syscalls |
| :--- | :--- |
| **Core Ledger & Gate (12)** | `sallim_wake`, `sallim_take`, `sallim_find`, `sallim_open`, `sallim_claim`, `sallim_fix`, `sallim_op_propose`, `sallim_publish`, `sallim_effect_propose`, `sallim_ask`, `sallim_note`, `sallim_finish` |
| **Document, Visual & Web (10)** | `sallim_docs`, `sallim_read`, `sallim_open_batch`, `sallim_table`, `sallim_match`, `sallim_reindex`, `sallim_look`, `sallim_scout_web`, `sallim_export_doc`, `sallim_browse` |
| **OS & Voice Extensions (6)** | `kordel_app_control`, `kordel_voice_call`, `kordel_install_app`, `kordel_coding_workshop`, `kordel_vm_bridge`, `kordel_voice_messenger` |

---

## Repository Layout

```text
kordel/
├── kordel                     # Primary CLI entrypoint (auto-locates uv / Python 3.12+)
├── sallim                     # Compatibility wrapper -> ./kordel
├── native/                    # Swift sources (SallimApp, sallim_native, DesktopGUI, AppleBrain, Vault) & build scripts
├── sallim_os/                 # Kernel: ledger, gate, witness, parsers, M4 exporter, lens, Maru UI, mobile, voice messenger & OS engines
├── kordel_brains/             # 4-tier brain router, /brains center UI, Keychain vault, OAuth PKCE & ScopedDispatcher
├── android_companion/         # Android API 31+ NotificationListener + RemoteInput HMAC (KORDEL1)
├── docs/assets/               # App icon, live screenshots, and showcase sheets
├── tests/                     # 15 graduation test suites (test_1 ~ test_15)
└── LICENSE                    # Apache License 2.0
```

## License

[Apache License, Version 2.0](LICENSE)
