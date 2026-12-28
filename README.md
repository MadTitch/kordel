<p align="center">
  <img src="docs/assets/promo-hero-en.png" alt="Kordel — AI-Native Operating Environment" width="100%" />
</p>

<p align="center">
  <strong><a href="README.md">English</a></strong> · <strong><a href="README.ko.md">한국어</a></strong>
</p>

<p align="center">
  <img src="https://img.shields.io/badge/macOS-Apple%20Silicon%20%7C%20macOS%2026%20Ready-0B1020?style=flat-square&logo=apple&logoColor=white" alt="macOS Apple Silicon" />
  <img src="https://img.shields.io/badge/MCP%20Syscalls-27%20Deterministic-1B684B?style=flat-square" alt="27 MCP Syscalls" />
  <img src="https://img.shields.io/badge/Graduation%20Tests-94%2F94%20PASS%20(14%20Suites)-14563D?style=flat-square" alt="94/94 Tests Pass" />
  <img src="https://img.shields.io/badge/License-Apache%202.0-D9A85B?style=flat-square" alt="Apache 2.0" />
  <img src="https://img.shields.io/badge/Python-3.12%2B%20%2B%20Swift-3776AB?style=flat-square" alt="Python 3.12 + Swift" />
</p>

---

# Kordel

**The AI-Native Operating Environment — AI runs the errands; the deterministic kernel holds the Seal.**

**Kordel** turns your Mac into an AI-native personal operating environment where AI reads your real documents (`.hwp`, `.hwpx`, `.xlsx`, `.docx`, `.pdf`, 2-column OCR scans), browses the web, controls legacy desktop apps without hijacking your mouse, places live phone reservations with mandatory AI disclosure, repackages Windows `.exe` apps, and supervises parallel `Claude Code` & `Codex` coding workshops in the background — while **every external side effect, credential, and number** is governed by a deterministic SQLite SHA-256 hash-chained kernel and a 1-time native macOS **Seal**.

---

## Why Kordel?

Today's autonomous AI agents fail in two predictable ways:

1. **Shell-first agents hold the keys to your whole machine.** One indirect prompt injection inside a PDF, email, or webpage can exfiltrate SSH keys, overwrite files, or fire duplicate messages/payments on retry.
2. **Cloud pixel-scraping bots are slow, brittle, and leak private data.** They upload your sensitive documents to remote servers, hijack your cursor, hallucinate numbers in exported spreadsheets, and collapse whenever a model hits a rate limit.

**Kordel separates *intelligence* from *authority* at the kernel boundary:**

- **Deterministic Gate & Empty-Handed Envelopes (`gate.py`)** — AI models never receive raw credentials, unrestricted shell access, or ambient authority. Each errand runs inside a frozen, scope-limited envelope; untrusted web/plugin content is quarantined at `grade=1` and cannot mint verified facts or trigger external actions.
- **1-Time Native macOS Seal (`sallim_native seal`)** — No browser JavaScript, no AI tool call, and no paired smartphone can sign an `R2`/`R3` external effect. Only a physical click on the native macOS `NSAlert` dialog on your host Mac binds a single-use TOCTOU digest approval.
- **Independent Witness CAS (`witness.py`)** — Every outbound send, email, webhook, or phone call executes through an atomic Compare-And-Swap witness receipt. Even under `SIGKILL` crash-recovery loops, **duplicate sends are mathematically `0`**.
- **Provenance-Anchored Numbers (`export_cert/1`)** — Published summaries and exported `.hwpx`, `.xlsx`, `.pdf`, and `.html` documents prohibit unanchored literal numbers; every figure binds to a verified `fact:*` anchor and ships with a chained cryptographic export certificate.

---

## Six Core Pillars

<p align="center">
  <img src="docs/assets/promo-bento-en.png" alt="Kordel — Six Pillars of an AI-Native OS" width="100%" />
</p>

| Pillar | What It Does | Hard Kernel Guarantees |
| :--- | :--- | :--- |
| **1. Deterministic Gate, 1-Time Seal & Witness CAS** | Single append-only SQLite SHA-256 hash-chained ledger (`ledger.py`) unifying documents, facts, views, asks, and effects. | `0` prompt-injection exfiltrations · `0` duplicate sends under `SIGKILL` · `127.0.0.1`-only HTTP + HttpOnly cookie + CSRF + `0` CORS headers. |
| **2. Zero-CLI 4-Tier Brains + Secret Drawer (`hush=1`)** | Opens with macOS 26 built-in `$0` LLM (`apple-llm`), 1-click local **`Muse Glimmer 1.5 (30B)`** / **`Qwen3.5-4B`** / **`Gemma 4 E2B`** (disk-space guarded), macOS Keychain OAuth, and automatic **Claude ↔ Codex** subscription quota relay. | `hush=1` Secret Drawer enforces double-barrier airgap — `0` bytes ever leave your Mac to cloud APIs or mobile companions. |
| **3. Lossless Document Kernel (`export_cert/1`)** | Non-destructive ingestion of **HWP 5.0**, **HWPX**, **XLSX**, **DOCX**, **PDF**, and 2-column OCR scans with Korean NFC 2-gram FTS5 search, 12-op reactive `/lens` boards, and verified multi-format export. | Zero mutation of source files · 24-permutation student-view non-interference (`0` answer leaks) · cryptographic `export_cert/1` on every export. |
| **4. Web, Legacy GUI & `.exe` → Linux Repackager** | Autonomous `WKWebView` browser (`sallim_browse`), zero-mouse `AXUIElement` + Vision OCR desktop control (`kordel_app_control`), non-executing static PE32/PE32+ `.exe` dissector (native Electron ASAR / Java JAR / .NET CIL repackaging + CJK Wine bottle), and QMP Idle Auto-Pause VM bridge (`kordel_vm_bridge`). | Hard-blocks self-seal/Terminal/Keychain/System Settings GUI clicks · `<1ms` VM wake from idle pause · non-Mac macOS EULA firewall · `0`-byte clean uninstall. |
| **5. Owner-Voice Phone Concierge** | Live Twilio/Telnyx + ElevenLabs `ulaw_8000` phone errands (`kordel_voice_call`) with real-time SSE captions (`/api/voice-call/events`). | Hardcoded first-sentence AI disclosure (`VOICE_IMPERSONATION_FORBIDDEN`) · zero-ledger `CallBrief` isolation · `<10ms` emergency kill-switch / owner takeover. |
| **6. Orca-Style Background Coding Workshop** | Chat normally while parallel **Claude Code** and **Codex** workers develop and test in isolated `git worktree`s (`kordel_coding_workshop`) with live SSE logs and `needs_you` decision cards. | macOS `sandbox-exec` kernel isolation blocks writes outside the worktree and blocks `~/.ssh` reads · `R2`/`R3` TOCTOU Seal required for merge/push. |

---

## Live Working Screenshots

*Every image below is captured directly from live running `Kordel` servers (`MaruServer` + `MobileCompanionServer` + `/brains` + `/lens`) seeded with real HWPX, XLSX, and PDF documents.*

| Live Workspace (`한 장` · Ask, Seal Request, Workshop & Provenance) | Brain Connection Center (`GET /brains` · On-Device, Local 30B & Relay) |
| :---: | :---: |
| <img src="docs/assets/live-01-workspace.png" alt="Kordel Live Workspace" width="100%" /> | <img src="docs/assets/live-02-brain-center.png" alt="Kordel Brain Connection Center" width="100%" /> |
| **Mobile Companion (`M3` 1-Time QR Pairing & Mac-Only Seal Boundary)** | **Interactive 3-Column Board (`한 판` · Evidence, 12-Op Lens & `export_cert/1`)** |
| <img src="docs/assets/live-03-mobile-companion.png" alt="Kordel Mobile Companion" width="100%" /> | <img src="docs/assets/live-04-interactive-board.png" alt="Kordel Interactive Board & M4 Export Certificates" width="100%" /> |

---

## How Kordel Compares

| Capability | **Kordel** | Raw CLI Coding Agents | Shell-First Autonomous Agents | Cloud Pixel-Scraping Agents |
| :--- | :---: | :---: | :---: | :---: |
| **Deterministic Kernel & 1-Time Native Seal** | **Yes (macOS NSAlert + TOCTOU)** | Partial (terminal prompts) | No (ambient shell keys) | No (remote click loops) |
| **Duplicate-Send Proof under `SIGKILL`** | **0 duplicates (Witness CAS)** | N/A | Vulnerable on retry | Vulnerable on retry |
| **Secret Drawer (`hush=1`) Local Airgap** | **0 bytes leave Mac** | Manual | Manual | Cloud-dependent |
| **Zero-CLI `$0` Start + Local 30B + Quota Relay** | **4-Tier Router (Apple / Local / OAuth / CLI)** | Single provider CLI | API key required | Paid cloud subscription |
| **HWP 5.0 / HWPX / XLSX / 2-Col OCR + Certs** | **Lossless + `export_cert/1`** | Raw text scripts | Fragile scripts | Screenshot OCR only |
| **Zero-Mouse Desktop GUI + `.exe` Repackager + VM** | **AXUI + Static PE + `<1ms` Idle-Pause VM** | No | No / screen hijack | Hijacks cursor |
| **Phone Concierge with Safety Pins** | **AI Disclosure + `CallBrief` + `<10ms` Kill** | No | No | No |
| **Background Isolated Git Coding Workshop** | **`sandbox-exec` + Parallel `git worktree`s** | Single foreground session | Unsandboxed shell | No |

---

## Quickstart (macOS Apple Silicon & CLI)

### Requirements
- **macOS 14+** on Apple Silicon (macOS 26 unlocks built-in `$0` on-device `apple-llm` via `FoundationModels`)
- **Python 3.12+** (zero third-party pip packages required — pure Python standard library + native Swift helpers)
- **Xcode Command Line Tools** (`swiftc`, `codesign`) and optional **Node.js 20+** (for the 12-op lens test verification)

### 1. Clone & Build the Slim Native App Bundle (`dist/Kordel.app`)

```bash
git clone https://github.com/MadTitch/kordel.git
cd kordel

# Compiles Swift native helpers (sallim_native, apple-llm, kordel-vault),
# embeds Kordel.icns, assembles dist/Kordel.app (< 4 MB), and deep-codesigns it.
./native/build_app.sh
```

### 2. Launch Kordel

```bash
# Launch the native macOS desktop app (Kordel.app)
./kordel app

# Or start the local Maru web workspace directly (127.0.0.1 + 256-bit session token)
./kordel maru
```

> Open **`/brains`** inside Kordel to connect Apple on-device AI, install local **`Muse Glimmer 1.5 (30B)`** or **`Qwen3.5-4B`**, link macOS Keychain cloud accounts, or enable automatic **Claude ↔ Codex** subscription relay.

### 3. Verify All 14 Graduation Test Suites (`94/94 PASS`)

```bash
# Fast offline verification of all 14 suites (ledger, gate, SIGKILL CAS, 7-format ingest,
# 12-op lens 24-permutation proof, M2/M4 export certs, mobile, browser, brains, Phase 3A–3G)
./kordel test --skip-live-cli

# Full graduation run including live CLI probes
./kordel test
```

> `./sallim` remains a backwards-compatible wrapper for `./kordel`, and HTTP/WKWebView bridges accept both `X-Kordel-*` and `X-Sallim-*` headers seamlessly.

---

## Architecture & 27 Deterministic MCP Syscalls

```mermaid
flowchart TB
    subgraph UI["Surfaces (Zero Direct Authority)"]
        APP["Kordel.app (Native WKWebView + Voice)"]
        MARU["Maru Local UI (127.0.0.1 + CSRF)"]
        MOB["iPhone / Android Companion (LAN QR · Read & Request Seal Only)"]
    end

    subgraph BRAINS["4-Tier Zero-CLI Brain Router (kordel_brains/)"]
        T1["Tier 1: macOS 26 apple-llm ($0 On-Device)"]
        T2["Tier 2: Local MLX/Ollama (Muse Glimmer 30B · Qwen3.5-4B)"]
        T3["Tier 3: macOS Keychain OAuth / API"]
        T4["Tier 4: Claude ↔ Codex Quota Relay (ScopedDispatcher)"]
    end

    subgraph KERNEL["Deterministic Kordel Kernel (27 MCP Syscalls)"]
        GATE["Gate & Frozen Envelopes (hush=1 Airgap · grade=1 Quarantine)"]
        LEDGER["SQLite SHA-256 Hash-Chained Ledger + FTS5 2-Gram"]
        SEAL["macOS Native Seal (sallim_native NSAlert · TOCTOU Digest)"]
        WITNESS["Independent Witness CAS (0 Duplicate Sends under SIGKILL)"]
    end

    subgraph ENGINES["Execution Engines (Phase 3A–3G)"]
        DOCS["M4 Lossless Doc Kernel (HWP/HWPX/XLSX/PDF + export_cert/1)"]
        GUI["Autonomous Browser · AXUI+OCR GUI · .exe Repackager · Idle-Pause VM"]
        VOICE["Owner-Voice Phone Concierge (AI Disclosure · CallBrief · <10ms Kill)"]
        SHOP["Background Coding Workshop (sandbox-exec + Parallel git worktrees)"]
    end

    UI --> BRAINS
    BRAINS -->|"27 JSON-RPC Syscalls"| GATE
    GATE <--> LEDGER
    GATE -->|"R2/R3 Proposals"| SEAL
    SEAL -->|"1-Time Physical Approval"| WITNESS
    WITNESS --> ENGINES
```

### All 27 MCP System Calls (`sallim_os/mcp_server.py`)

| Category | Syscalls | Purpose |
| :--- | :--- | :--- |
| **Core Ledger, Provenance & Gate (12)** | `sallim_wake`, `sallim_take`, `sallim_find`, `sallim_open`, `sallim_claim`, `sallim_fix`, `sallim_op_propose`, `sallim_publish`, `sallim_effect_propose`, `sallim_ask`, `sallim_note`, `sallim_finish` | Model-neutral handoff (`wake v2`), 2-gram FTS5 search, provenance-verified facts, `{f:anchor}` view publishing, `R2`/`R3` effect proposals, interactive user asks. |
| **Document, Visual & Web Engines (10)** | `sallim_docs`, `sallim_read`, `sallim_open_batch`, `sallim_table`, `sallim_match`, `sallim_reindex`, `sallim_look`, `sallim_scout_web`, `sallim_export_doc`, `sallim_browse` | Structured HWP/HWPX/XLSX/PDF reading, 1-call cross-matching, multimodal PDF/image `look`, empty-handed web scouting, M4 `export_cert/1` export, autonomous `WKWebView` browsing. |
| **Phase 3 OS Extensions (5)** | `kordel_app_control`, `kordel_voice_call`, `kordel_install_app`, `kordel_coding_workshop`, `kordel_vm_bridge` | Zero-mouse `AXUIElement`+OCR desktop control, owner-voice phone concierge, static PE `.exe` repackager, `sandbox-exec` Git coding workshop, QMP Idle Auto-Pause VM bridge. |

---

## Repository Structure

```text
kordel/
├── kordel                     # Primary CLI entrypoint (auto-locates uv / Python 3.12+)
├── sallim                     # Compatibility wrapper -> ./kordel
├── native/                    # Native Swift sources (SallimApp, sallim_native, DesktopGUI,
│                              # AppleBrain, apple-llm, Vault, kordel-vault), Kordel.icns & build scripts
├── sallim_os/                 # Deterministic kernel: ledger, gate, witness, parsers, M2/M4 exporter,
│                              # 12-op lens, Maru HTTP server, mobile companion & Phase 3A/3C–3G engines
├── kordel_brains/             # Phase 3B 4-Tier Zero-CLI brain router, /brains center UI,
│                              # Keychain vault, OAuth PKCE, local model catalog & ScopedDispatcher
├── android_companion/         # Android API 31+ NotificationListener + RemoteInput HMAC (KORDEL1)
├── docs/assets/               # Official Kordel icon, live working screenshots & showcase banners
├── tests/                     # 14 graduation test suites (test_1 ~ test_14, 94 checks total)
└── LICENSE                    # Apache License 2.0
```

---

## License

Licensed under the **[Apache License, Version 2.0](LICENSE)**.
