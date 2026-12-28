#!/usr/bin/env bash
set -euo pipefail
DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
SRC="${DIR}/sallim_native.swift"
GUI_SRC="${DIR}/DesktopGUI.swift"
OUT="${DIR}/sallim_native"

# 1. sallim_native (OCR, PDF, Seal, TTS/STT, QR, WKWebView Browser, DesktopGUI AX/Vision, Clipboard Handoff)
if [[ ! -x "${OUT}" || "${SRC}" -nt "${OUT}" || "${GUI_SRC}" -nt "${OUT}" ]]; then
  /usr/bin/swiftc -O -parse-as-library \
    -framework AppKit \
    -framework ApplicationServices \
    -framework Vision \
    -framework PDFKit \
    -framework Speech \
    -framework AVFoundation \
    -framework CoreGraphics \
    -framework CoreImage \
    -framework CoreText \
    -framework ImageIO \
    -framework CryptoKit \
    -framework WebKit \
    "${SRC}" "${GUI_SRC}" -o "${OUT}"
  chmod +x "${OUT}"
fi

# 2. apple-llm (macOS 26 on-device FoundationModels helper)
APPLE_OUT="${DIR}/apple-llm"
if [[ -f "${DIR}/AppleBrain.swift" && -f "${DIR}/apple-llm.swift" ]]; then
  if [[ ! -x "${APPLE_OUT}" || "${DIR}/AppleBrain.swift" -nt "${APPLE_OUT}" || "${DIR}/apple-llm.swift" -nt "${APPLE_OUT}" ]]; then
    /usr/bin/swiftc -O -swift-version 5 -parse-as-library \
      "${DIR}/AppleBrain.swift" "${DIR}/apple-llm.swift" -o "${APPLE_OUT}"
    chmod +x "${APPLE_OUT}"
  fi
fi

# 3. kordel-vault (macOS Keychain helper for dev/test CLI mode)
VAULT_OUT="${DIR}/kordel-vault"
if [[ -f "${DIR}/Vault.swift" && -f "${DIR}/kordel-vault.swift" ]]; then
  if [[ ! -x "${VAULT_OUT}" || "${DIR}/Vault.swift" -nt "${VAULT_OUT}" || "${DIR}/kordel-vault.swift" -nt "${VAULT_OUT}" ]]; then
    /usr/bin/swiftc -O -parse-as-library \
      -framework AppKit \
      -framework Security \
      "${DIR}/Vault.swift" "${DIR}/kordel-vault.swift" -o "${VAULT_OUT}"
    chmod +x "${VAULT_OUT}"
  fi
fi
