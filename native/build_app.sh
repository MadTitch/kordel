#!/usr/bin/env bash
set -euo pipefail

DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
ROOT_DIR="$(cd "${DIR}/.." && pwd)"
APP_OUT="${ROOT_DIR}/dist/Kordel.app"
INSTALL_TO_APPS=0

while [[ $# -gt 0 ]]; do
  case "$1" in
    --out)
      APP_OUT="$2"
      shift 2
      ;;
    --install)
      INSTALL_TO_APPS=1
      shift
      ;;
    *)
      echo "Unknown option: $1" >&2
      exit 1
      ;;
  esac
done

# 1. Ensure sallim_native, apple-llm, and kordel-vault CLI helpers are up-to-date
bash "${DIR}/build.sh"

# 2. Assemble slim .app bundle skeleton (< 10MB; connects to project runtime via runtime_root.txt)
CONTENTS="${APP_OUT}/Contents"
MACOS_DIR="${CONTENTS}/MacOS"
RES_DIR="${CONTENTS}/Resources"

rm -rf "${APP_OUT}"
mkdir -p "${MACOS_DIR}" "${RES_DIR}"

# 3. Compile SallimApp.swift + Vault.swift into Contents/MacOS/KordelApp
/usr/bin/swiftc -O -parse-as-library \
  -framework AppKit \
  -framework WebKit \
  -framework CoreImage \
  -framework AVFoundation \
  -framework Speech \
  -framework Security \
  "${DIR}/SallimApp.swift" "${DIR}/Vault.swift" \
  -o "${MACOS_DIR}/KordelApp"
chmod +x "${MACOS_DIR}/KordelApp"

# 4. Copy lightweight native helpers (sallim_native + apple-llm), icon, and write runtime_root.txt
cp "${DIR}/sallim_native" "${RES_DIR}/sallim_native"
chmod +x "${RES_DIR}/sallim_native"
if [[ -x "${DIR}/apple-llm" ]]; then
  cp "${DIR}/apple-llm" "${RES_DIR}/apple-llm"
  chmod +x "${RES_DIR}/apple-llm"
fi
if [[ -f "${DIR}/Kordel.icns" ]]; then
  cp "${DIR}/Kordel.icns" "${RES_DIR}/Kordel.icns"
fi
printf '%s\n' "${ROOT_DIR}" > "${RES_DIR}/runtime_root.txt"

# 5. Write Info.plist for Kordel (app.kordel.desktop) with TCC permission descriptions & LocalNetworking
cat > "${CONTENTS}/Info.plist" <<'PLIST'
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
  <key>CFBundleDevelopmentRegion</key>
  <string>ko</string>
  <key>CFBundleDisplayName</key>
  <string>Kordel</string>
  <key>CFBundleExecutable</key>
  <string>KordelApp</string>
  <key>CFBundleIconFile</key>
  <string>Kordel</string>
  <key>CFBundleIdentifier</key>
  <string>app.kordel.desktop</string>
  <key>CFBundleInfoDictionaryVersion</key>
  <string>6.0</string>
  <key>CFBundleName</key>
  <string>Kordel</string>
  <key>CFBundlePackageType</key>
  <string>APPL</string>
  <key>CFBundleShortVersionString</key>
  <string>0.3.0</string>
  <key>CFBundleVersion</key>
  <string>3</string>
  <key>LSMinimumSystemVersion</key>
  <string>14.0</string>
  <key>NSHighResolutionCapable</key>
  <true/>
  <key>NSMicrophoneUsageDescription</key>
  <string>Kordel에서 온디바이스 한국어 음성 지시와 말로 고치기를 위해 마이크를 사용합니다. 음성은 외부 서버로 전송되지 않습니다.</string>
  <key>NSSpeechRecognitionUsageDescription</key>
  <string>macOS 온디바이스 한국어 음성 인식으로 지시를 텍스트로 변환합니다.</string>
  <key>NSLocalNetworkUsageDescription</key>
  <string>같은 Wi-Fi의 아이폰과 QR 코드로 안전하게 연결해 Kordel Companion 대화를 이어가기 위해 로컬 네트워크를 사용합니다.</string>
  <key>NSAppTransportSecurity</key>
  <dict>
    <key>NSAllowsLocalNetworking</key>
    <true/>
  </dict>
</dict>
</plist>
PLIST

# 6. Ad-hoc deep code signing & strict verification
codesign --force --deep --sign - "${APP_OUT}"
codesign --verify --deep --strict "${APP_OUT}"

echo "Built & signed: ${APP_OUT}"

if [[ "${INSTALL_TO_APPS}" -eq 1 ]]; then
  mkdir -p "${HOME}/Applications"
  rm -rf "${HOME}/Applications/Kordel.app"
  cp -R "${APP_OUT}" "${HOME}/Applications/Kordel.app"
  echo "Installed: ${HOME}/Applications/Kordel.app"
fi
