import AppKit
import ApplicationServices
import CoreGraphics
import CoreText
import CryptoKit
import Foundation
import ImageIO
import UniformTypeIdentifiers
import Vision

// MARK: - Normalization Helpers (printJSON and sha256HexData are defined in sallim_native.swift)

func normalizeToken(_ raw: String) -> String {
  let nfkc = raw.precomposedStringWithCompatibilityMapping.lowercased()
  let scalars = nfkc.unicodeScalars.filter { !CharacterSet.whitespacesAndNewlines.contains($0) && $0 != "_" && $0 != "-" && $0 != "." }
  return String(String.UnicodeScalarView(scalars))
}

func normalizeTextForMatch(_ raw: String) -> String {
  let nfc = raw.precomposedStringWithCanonicalMapping.lowercased()
  let parts = nfc.components(separatedBy: .whitespacesAndNewlines).filter { !$0.isEmpty }
  return parts.joined(separator: " ")
}

func compactTextForMatch(_ raw: String) -> String {
  let nfc = raw.precomposedStringWithCanonicalMapping.lowercased()
  return nfc.components(separatedBy: .whitespacesAndNewlines).joined()
}

// MARK: - Native Kernel-Layer Hard Block (Defense-in-Depth)

enum NativeBlockKind: String {
  case allowed
  case selfSeal = "GUI_SELF_SEAL_FORBIDDEN"
  case systemApp = "GUI_APP_FORBIDDEN"
}

let SELF_SEAL_BUNDLE_PREFIXES: [String] = [
  "app.kordel.",
  "kr.sallim.",
  "com.kordel.",
  "com.sallim.",
  "io.kordel.",
]

let SELF_SEAL_EXACT_BUNDLES: Set<String> = [
  "app.kordel",
  "kr.sallim",
  "com.kordel",
  "com.sallim",
]

let SELF_SEAL_NAMES: Set<String> = [
  "kordel",
  "kordelnative",
  "kordeldesktop",
  "살림",
  "sallim",
  "sallimnative",
  "sallimapp",
  "sallimos",
  "desktopgui",
]

let HARD_DENY_BUNDLES: Set<String> = [
  "com.apple.terminal",
  "com.googlecode.iterm2",
  "dev.warp.warp-stable",
  "io.alacritty",
  "net.kovidgoyal.kitty",
  "com.mitchellh.ghostty",
  "com.github.wez.wezterm",
  "com.apple.systempreferences",
  "com.apple.systemsettings",
  "com.apple.keychainaccess",
  "com.apple.passwords",
  "com.apple.securityagent",
  "com.apple.usernotificationcenter",
  "com.apple.coreservicesuiagent",
  "com.apple.loginwindow",
  "com.apple.authorizationhost",
  "com.apple.diskutility",
  "com.apple.activitymonitor",
  "com.apple.console",
  "com.apple.scripteditor2",
  "com.apple.automator",
  "com.apple.shortcuts",
]

let HARD_DENY_BUNDLE_PREFIXES: [String] = [
  "com.1password.",
  "com.agilebits.onepassword",
  "com.bitwarden.",
  "com.lastpass.",
  "com.dashlane.",
  "org.keepassxc.",
  "com.orca.",
  "app.orca.",
  "ai.orca.",
]

let HARD_DENY_NAMES: Set<String> = [
  "terminal",
  "터미널",
  "iterm",
  "iterm2",
  "warp",
  "alacritty",
  "kitty",
  "ghostty",
  "wezterm",
  "systemsettings",
  "systempreferences",
  "시스템설정",
  "시스템환경설정",
  "keychainaccess",
  "키체인접근",
  "keychain",
  "passwords",
  "암호",
  "1password",
  "bitwarden",
  "lastpass",
  "dashlane",
  "keepassxc",
  "orca",
  "securityagent",
  "authorizationhost",
  "scripteditor",
  "스크립트편집기",
  "automator",
]

func classifyHardBlock(pid: pid_t?, bundleId: String, appName: String) -> (NativeBlockKind, String) {
  let myPid = ProcessInfo.processInfo.processIdentifier
  if let p = pid, p == myPid {
    return (.selfSeal, "자기 프로세스(PID \(p))에 대한 GUI 조작은 도장 위조 방지를 위해 커널 레벨에서 영구 차단됩니다.")
  }

  let bLow = bundleId.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
  let nNorm = normalizeToken(appName)

  if !bLow.isEmpty {
    if SELF_SEAL_EXACT_BUNDLES.contains(bLow) || SELF_SEAL_BUNDLE_PREFIXES.contains(where: { bLow.hasPrefix($0) }) {
      return (.selfSeal, "자체 도장/승인 앱(\(bundleId))에 대한 GUI 조작은 커널 레벨에서 영구 차단됩니다.")
    }
  }
  if !nNorm.isEmpty && (SELF_SEAL_NAMES.contains(nNorm) || nNorm.contains("kordel") || nNorm.contains("sallim") || nNorm.contains("살림")) {
    return (.selfSeal, "자체 도장/승인 앱(\(appName))에 대한 GUI 조작은 커널 레벨에서 영구 차단됩니다.")
  }

  if !bLow.isEmpty {
    if HARD_DENY_BUNDLES.contains(bLow) || HARD_DENY_BUNDLE_PREFIXES.contains(where: { bLow.hasPrefix($0) }) {
      return (.systemApp, "시스템·터미널·보안·비밀번호 관리 앱(\(bundleId))은 커널 레벨에서 영구 차단됩니다.")
    }
  }
  if !nNorm.isEmpty && HARD_DENY_NAMES.contains(nNorm) {
    return (.systemApp, "시스템·터미널·보안 앱(\(appName))은 커널 레벨에서 영구 차단됩니다.")
  }

  return (.allowed, "")
}

let SECURITY_POPUP_PATTERNS: [String] = [
  "keychain",
  "키체인",
  "passkey",
  "패스키",
  "security key",
  "보안 키",
  "1password",
  "bitwarden",
  "암호 저장",
  "save password",
  "인증서 선택",
  "select a certificate",
  "allow access",
  "권한 요청",
  "손쉬운 사용",
  "accessibility access",
  "touch id",
  "도장 승인",
  "kordel seal",
  "살림 도장",
]

func isSecurityPopupTitle(_ title: String) -> Bool {
  let low = normalizeTextForMatch(title)
  guard !low.isEmpty else { return false }
  return SECURITY_POPUP_PATTERNS.contains { low.contains($0) }
}

// MARK: - App Resolution Helper

struct TargetAppInfo {
  let pid: pid_t
  let bundleId: String
  let appName: String
}

func resolveTargetApp(pid: pid_t?, bundleId: String?) -> TargetAppInfo? {
  if let p = pid {
    if let app = NSRunningApplication(processIdentifier: p) {
      return TargetAppInfo(
        pid: p,
        bundleId: app.bundleIdentifier ?? "",
        appName: app.localizedName ?? ""
      )
    }
    // Process may be a background binary without NSRunningApplication entry
    if kill(p, 0) == 0 {
      return TargetAppInfo(pid: p, bundleId: bundleId ?? "", appName: "")
    }
    return nil
  }

  if let bid = bundleId, !bid.isEmpty {
    let matches = NSRunningApplication.runningApplications(withBundleIdentifier: bid)
    if let first = matches.first {
      return TargetAppInfo(
        pid: first.processIdentifier,
        bundleId: first.bundleIdentifier ?? bid,
        appName: first.localizedName ?? ""
      )
    }
  }
  return nil
}

// MARK: - 1. gui-auth

func runGuiAuth(_ args: [String]) -> Int32 {
  let shouldPrompt = args.contains("--prompt")
  let trusted: Bool
  if shouldPrompt {
    let opts = ["AXTrustedCheckOptionPrompt": true] as CFDictionary
    trusted = AXIsProcessTrustedWithOptions(opts)
  } else {
    trusted = AXIsProcessTrusted()
  }
  let screenTrusted = CGPreflightScreenCaptureAccess()

  printJSON([
    "ok": true,
    "code": trusted ? "OK" : "AX_PERMISSION_REQUIRED",
    "ax_trusted": trusted,
    "screen_capture_trusted": screenTrusted,
    "prompted": shouldPrompt,
    "pid": Int(ProcessInfo.processInfo.processIdentifier),
    "hint": trusted
      ? "손쉬운 사용(Accessibility) 권한이 활성화되어 있습니다."
      : "시스템 설정 > 개인정보 보호 및 보안 > 손쉬운 사용에서 앱을 허용해 주세요."
  ])
  return 0
}

// MARK: - 2. gui-windows

func runGuiWindows(_ args: [String]) -> Int32 {
  var filterPid: pid_t? = nil
  var filterBundleId: String? = nil
  var onScreenOnly = true

  var i = 0
  while i < args.count {
    switch args[i] {
    case "--pid":
      if i + 1 < args.count, let v = Int32(args[i + 1]) {
        filterPid = pid_t(v)
        i += 1
      }
    case "--bundle-id":
      if i + 1 < args.count {
        filterBundleId = args[i + 1]
        i += 1
      }
    case "--all":
      onScreenOnly = false
    case "--on-screen-only":
      onScreenOnly = true
    default:
      break
    }
    i += 1
  }

  let options: CGWindowListOption = onScreenOnly
    ? [.optionOnScreenOnly, .excludeDesktopElements]
    : [.optionAll, .excludeDesktopElements]

  guard let rawList = CGWindowListCopyWindowInfo(options, kCGNullWindowID) as? [[String: Any]] else {
    printJSON([
      "ok": false,
      "code": "WINDOW_LIST_FAILED",
      "error": "CGWindowListCopyWindowInfo returned nil"
    ])
    return 1
  }

  var appCache: [pid_t: (String, String, Bool)] = [:]
  var windows: [[String: Any]] = []

  for item in rawList {
    guard let ownerPidNum = item[kCGWindowOwnerPID as String] as? NSNumber else { continue }
    let ownerPid = pid_t(ownerPidNum.int32Value)
    if let fp = filterPid, ownerPid != fp { continue }

    let (bundleId, appName, isActive): (String, String, Bool)
    if let cached = appCache[ownerPid] {
      (bundleId, appName, isActive) = cached
    } else if let running = NSRunningApplication(processIdentifier: ownerPid) {
      let b = running.bundleIdentifier ?? ""
      let n = running.localizedName ?? (item[kCGWindowOwnerName as String] as? String ?? "")
      let a = running.isActive
      appCache[ownerPid] = (b, n, a)
      (bundleId, appName, isActive) = (b, n, a)
    } else {
      let n = item[kCGWindowOwnerName as String] as? String ?? ""
      appCache[ownerPid] = ("", n, false)
      (bundleId, appName, isActive) = ("", n, false)
    }

    if let fb = filterBundleId, bundleId.lowercased() != fb.lowercased() { continue }

    let winId = (item[kCGWindowNumber as String] as? NSNumber)?.intValue ?? 0
    let title = (item[kCGWindowName as String] as? String) ?? ""
    let layer = (item[kCGWindowLayer as String] as? NSNumber)?.intValue ?? 0
    let isOnscreen = (item[kCGWindowIsOnscreen as String] as? NSNumber)?.boolValue ?? false

    var boundsDict: [String: Double] = ["x": 0, "y": 0, "width": 0, "height": 0]
    if let bRaw = item[kCGWindowBounds as String] as? [String: Any],
       let rect = CGRect(dictionaryRepresentation: bRaw as CFDictionary) {
      boundsDict = [
        "x": Double(rect.origin.x),
        "y": Double(rect.origin.y),
        "width": Double(rect.size.width),
        "height": Double(rect.size.height)
      ]
    }

    // Skip zero-area helper surfaces unless specifically filtered
    if filterPid == nil && filterBundleId == nil && (boundsDict["width"] ?? 0) < 2 && (boundsDict["height"] ?? 0) < 2 {
      continue
    }

    let (blockKind, _) = classifyHardBlock(pid: ownerPid, bundleId: bundleId, appName: appName)

    windows.append([
      "pid": Int(ownerPid),
      "bundle_id": bundleId,
      "app_name": appName,
      "window_id": winId,
      "title": title,
      "layer": layer,
      "is_onscreen": isOnscreen,
      "is_active": isActive,
      "bounds": boundsDict,
      "hard_block": blockKind == .allowed ? "none" : blockKind.rawValue
    ])
  }

  printJSON([
    "ok": true,
    "count": windows.count,
    "windows": windows
  ])
  return 0
}

// MARK: - AXUIElement Helpers

func axCopyAttribute(_ el: AXUIElement, _ attr: String) -> CFTypeRef? {
  var value: CFTypeRef?
  let err = AXUIElementCopyAttributeValue(el, attr as CFString, &value)
  return err == .success ? value : nil
}

func axStringAttribute(_ el: AXUIElement, _ attr: String) -> String {
  guard let v = axCopyAttribute(el, attr) else { return "" }
  if let s = v as? String { return s }
  if let n = v as? NSNumber { return n.stringValue }
  return ""
}

func axBoolAttribute(_ el: AXUIElement, _ attr: String, defaultVal: Bool = false) -> Bool {
  guard let v = axCopyAttribute(el, attr) else { return defaultVal }
  if let n = v as? NSNumber { return n.boolValue }
  return defaultVal
}

func axFrame(_ el: AXUIElement) -> [String: Double]? {
  var pos = CGPoint.zero
  var size = CGSize.zero
  guard let posRef = axCopyAttribute(el, kAXPositionAttribute),
        let sizeRef = axCopyAttribute(el, kAXSizeAttribute),
        CFGetTypeID(posRef) == AXValueGetTypeID(),
        CFGetTypeID(sizeRef) == AXValueGetTypeID() else {
    return nil
  }
  let posVal = posRef as! AXValue
  let sizeVal = sizeRef as! AXValue
  guard AXValueGetValue(posVal, .cgPoint, &pos),
        AXValueGetValue(sizeVal, .cgSize, &size) else {
    return nil
  }
  return [
    "x": Double(pos.x),
    "y": Double(pos.y),
    "width": Double(size.width),
    "height": Double(size.height)
  ]
}

func axActions(_ el: AXUIElement) -> [String] {
  var namesRef: CFArray?
  let err = AXUIElementCopyActionNames(el, &namesRef)
  guard err == .success, let arr = namesRef as? [String] else { return [] }
  return arr
}

func axChildren(_ el: AXUIElement) -> [AXUIElement] {
  if let arr = axCopyAttribute(el, kAXChildrenAttribute) as? [AXUIElement], !arr.isEmpty {
    return arr
  }
  if let arr = axCopyAttribute(el, kAXVisibleChildrenAttribute) as? [AXUIElement], !arr.isEmpty {
    return arr
  }
  return []
}

let INTERACTIVE_OR_LABELED_ROLES: Set<String> = [
  "AXWindow",
  "AXSheet",
  "AXDialog",
  "AXButton",
  "AXTextField",
  "AXTextArea",
  "AXSecureTextField",
  "AXCheckBox",
  "AXRadioButton",
  "AXPopUpButton",
  "AXComboBox",
  "AXMenuButton",
  "AXMenuBarItem",
  "AXMenuItem",
  "AXTabGroup",
  "AXTab",
  "AXLink",
  "AXSlider",
  "AXIncrementor",
  "AXStaticText",
  "AXTable",
  "AXRow",
  "AXCell",
  "AXOutline",
  "AXToolbar",
]

struct CollectedAXNode {
  let ref: String
  let element: AXUIElement
  let role: String
  let subrole: String
  let title: String
  let desc: String
  let label: String
  let value: String
  let enabled: Bool
  let actions: [String]
  let frame: [String: Double]?
  let path: [Int]
  let depth: Int
  let windowTitle: String

  func toDict() -> [String: Any] {
    var d: [String: Any] = [
      "ref": ref,
      "role": role,
      "subrole": subrole,
      "title": title,
      "description": desc,
      "label": label,
      "value": value,
      "enabled": enabled,
      "actions": actions,
      "path": path,
      "depth": depth,
      "window_title": windowTitle
    ]
    if let f = frame {
      d["frame"] = f
    }
    return d
  }
}

func collectAXTree(
  appElement: AXUIElement,
  maxDepth: Int,
  maxElements: Int,
  windowTitleFilter: String?
) -> ([CollectedAXNode], Int) {
  var collected: [CollectedAXNode] = []
  var visitedCount = 0
  let maxVisited = max(2000, maxElements * 12)

  var roots: [(AXUIElement, [Int], String)] = []
  if let windows = axCopyAttribute(appElement, kAXWindowsAttribute) as? [AXUIElement], !windows.isEmpty {
    for (idx, w) in windows.enumerated() {
      let wt = axStringAttribute(w, kAXTitleAttribute)
      if let f = windowTitleFilter, !f.isEmpty,
         !wt.localizedCaseInsensitiveContains(f) {
        continue
      }
      roots.append((w, [idx], wt))
    }
  }
  if let menuBar = axCopyAttribute(appElement, kAXMenuBarAttribute),
     CFGetTypeID(menuBar) == AXUIElementGetTypeID() {
    roots.append((menuBar as! AXUIElement, [-1], "MenuBar"))
  }

  func walk(_ el: AXUIElement, depth: Int, path: [Int], winTitle: String) {
    if collected.count >= maxElements || visitedCount >= maxVisited || depth > maxDepth {
      return
    }
    visitedCount += 1

    let role = axStringAttribute(el, kAXRoleAttribute)
    let subrole = axStringAttribute(el, kAXSubroleAttribute)
    let title = axStringAttribute(el, kAXTitleAttribute)
    let desc = axStringAttribute(el, kAXDescriptionAttribute)
    let identifier = axStringAttribute(el, kAXIdentifierAttribute)
    let isSecure = (role == "AXSecureTextField" || subrole == "AXSecureTextField")
    let rawVal = isSecure ? "<REDACTED_PASSWORD>" : String(axStringAttribute(el, kAXValueAttribute).prefix(200))
    let enabled = axBoolAttribute(el, kAXEnabledAttribute, defaultVal: true)
    let actions = axActions(el)
    let label = [title, desc, isSecure ? "" : rawVal, identifier]
      .first { !$0.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty } ?? ""

    let isInteresting = INTERACTIVE_OR_LABELED_ROLES.contains(role)
      || !actions.isEmpty
      || !label.isEmpty

    if isInteresting && (role != "AXStaticText" || !label.isEmpty) {
      let ref = "@g\(collected.count + 1)"
      collected.append(
        CollectedAXNode(
          ref: ref,
          element: el,
          role: role,
          subrole: subrole,
          title: title,
          desc: desc,
          label: label,
          value: rawVal,
          enabled: enabled,
          actions: actions,
          frame: axFrame(el),
          path: path,
          depth: depth,
          windowTitle: winTitle
        )
      )
    }

    if depth < maxDepth && collected.count < maxElements && visitedCount < maxVisited {
      let kids = axChildren(el)
      for (idx, child) in kids.enumerated() {
        if collected.count >= maxElements || visitedCount >= maxVisited { break }
        walk(child, depth: depth + 1, path: path + [idx], winTitle: winTitle)
      }
    }
  }

  for (root, path, wt) in roots {
    walk(root, depth: 0, path: path, winTitle: wt)
  }

  return (collected, visitedCount)
}

// MARK: - 3. gui-inspect

func runGuiInspect(_ args: [String]) -> Int32 {
  var pid: pid_t? = nil
  var bundleId: String? = nil
  var maxDepth = 8
  var maxElements = 200
  var windowTitleFilter: String? = nil

  var i = 0
  while i < args.count {
    switch args[i] {
    case "--pid":
      if i + 1 < args.count, let v = Int32(args[i + 1]) {
        pid = pid_t(v)
        i += 1
      }
    case "--bundle-id":
      if i + 1 < args.count {
        bundleId = args[i + 1]
        i += 1
      }
    case "--max-depth":
      if i + 1 < args.count, let v = Int(args[i + 1]) {
        maxDepth = max(1, min(v, 20))
        i += 1
      }
    case "--max-elements":
      if i + 1 < args.count, let v = Int(args[i + 1]) {
        maxElements = max(1, min(v, 1000))
        i += 1
      }
    case "--window-title":
      if i + 1 < args.count {
        windowTitleFilter = args[i + 1]
        i += 1
      }
    default:
      break
    }
    i += 1
  }

  guard pid != nil || (bundleId != nil && !bundleId!.isEmpty) else {
    printJSON([
      "ok": false,
      "code": "INVALID_ARGUMENT",
      "error": "gui-inspect requires --pid <pid> or --bundle-id <id>"
    ])
    return 1
  }

  // Check native hard-block even before checking AX trust or touching target
  let resolved = resolveTargetApp(pid: pid, bundleId: bundleId)
  let effPid = resolved?.pid ?? pid
  let effBundle = resolved?.bundleId ?? bundleId ?? ""
  let effName = resolved?.appName ?? ""
  let (blockKind, blockReason) = classifyHardBlock(pid: effPid, bundleId: effBundle, appName: effName)
  if blockKind != .allowed {
    printJSON([
      "ok": false,
      "code": blockKind.rawValue,
      "error": blockReason,
      "target": ["pid": effPid.map(Int.init) as Any, "bundle_id": effBundle, "app_name": effName]
    ])
    return 2
  }

  guard AXIsProcessTrusted() else {
    printJSON([
      "ok": false,
      "code": "AX_PERMISSION_REQUIRED",
      "ax_trusted": false,
      "error": "macOS 손쉬운 사용(Accessibility) 권한이 부여되지 않았습니다.",
      "hint": "시스템 설정 > 개인정보 보호 및 보안 > 손쉬운 사용에서 실행 앱을 허용해 주세요."
    ])
    return 0
  }

  guard let target = resolved else {
    printJSON([
      "ok": false,
      "code": "GUI_APP_NOT_RUNNING",
      "error": "지정한 대상 앱을 찾을 수 없습니다.",
      "pid": pid.map(Int.init) as Any,
      "bundle_id": bundleId ?? ""
    ])
    return 1
  }

  let t0 = DispatchTime.now().uptimeNanoseconds
  let appEl = AXUIElementCreateApplication(target.pid)
  let (nodes, visited) = collectAXTree(
    appElement: appEl,
    maxDepth: maxDepth,
    maxElements: maxElements,
    windowTitleFilter: windowTitleFilter
  )
  let elapsedMs = Double(DispatchTime.now().uptimeNanoseconds - t0) / 1_000_000.0

  let summary = nodes.prefix(60).map { n in
    "\(n.ref) [\(n.role)] \(n.label.isEmpty ? "(unnamed)" : n.label)\(n.enabled ? "" : " (disabled)")"
  }

  printJSON([
    "ok": true,
    "code": "OK",
    "engine": "macOS ApplicationServices AXUIElement",
    "target": [
      "pid": Int(target.pid),
      "bundle_id": target.bundleId,
      "app_name": target.appName
    ],
    "max_depth": maxDepth,
    "visited_nodes": visited,
    "element_count": nodes.count,
    "elapsed_ms": (elapsedMs * 100).rounded() / 100,
    "summary_lines": summary,
    "elements": nodes.map { $0.toDict() }
  ])
  return 0
}

// MARK: - 4. gui-act (Background AX Action — Zero Mouse Pointer Movement)

func runGuiAct(_ args: [String]) -> Int32 {
  var pid: pid_t? = nil
  var bundleId: String? = nil
  var targetRef: String? = nil
  var matchRole: String? = nil
  var matchTitle: String? = nil
  var action = "press"
  var setValue: String? = nil
  var maxDepth = 8
  var maxElements = 200
  var dryRun = false

  var i = 0
  while i < args.count {
    switch args[i] {
    case "--pid":
      if i + 1 < args.count, let v = Int32(args[i + 1]) {
        pid = pid_t(v)
        i += 1
      }
    case "--bundle-id":
      if i + 1 < args.count {
        bundleId = args[i + 1]
        i += 1
      }
    case "--ref":
      if i + 1 < args.count {
        targetRef = args[i + 1]
        i += 1
      }
    case "--role":
      if i + 1 < args.count {
        matchRole = args[i + 1]
        i += 1
      }
    case "--title":
      if i + 1 < args.count {
        matchTitle = args[i + 1]
        i += 1
      }
    case "--action":
      if i + 1 < args.count {
        action = args[i + 1].lowercased()
        i += 1
      }
    case "--value":
      if i + 1 < args.count {
        setValue = args[i + 1]
        i += 1
      }
    case "--max-depth":
      if i + 1 < args.count, let v = Int(args[i + 1]) {
        maxDepth = max(1, min(v, 20))
        i += 1
      }
    case "--max-elements":
      if i + 1 < args.count, let v = Int(args[i + 1]) {
        maxElements = max(1, min(v, 1000))
        i += 1
      }
    case "--dry-run":
      dryRun = true
    default:
      break
    }
    i += 1
  }

  guard pid != nil || (bundleId != nil && !bundleId!.isEmpty) else {
    printJSON([
      "ok": false,
      "code": "INVALID_ARGUMENT",
      "error": "gui-act requires --pid <pid> or --bundle-id <id>"
    ])
    return 1
  }

  guard targetRef != nil || matchTitle != nil || matchRole != nil else {
    printJSON([
      "ok": false,
      "code": "INVALID_ARGUMENT",
      "error": "gui-act requires --ref <@gN> or (--role / --title)"
    ])
    return 1
  }

  // Native kernel-layer hard block FIRST
  let resolved = resolveTargetApp(pid: pid, bundleId: bundleId)
  let effPid = resolved?.pid ?? pid
  let effBundle = resolved?.bundleId ?? bundleId ?? ""
  let effName = resolved?.appName ?? ""
  let (blockKind, blockReason) = classifyHardBlock(pid: effPid, bundleId: effBundle, appName: effName)
  if blockKind != .allowed {
    printJSON([
      "ok": false,
      "code": blockKind.rawValue,
      "error": blockReason,
      "mouse_moved": false,
      "executed": false
    ])
    return 2
  }

  guard AXIsProcessTrusted() else {
    printJSON([
      "ok": false,
      "code": "AX_PERMISSION_REQUIRED",
      "ax_trusted": false,
      "mouse_moved": false,
      "executed": false,
      "error": "macOS 손쉬운 사용(Accessibility) 권한이 필요합니다."
    ])
    return 0
  }

  guard let target = resolved else {
    printJSON([
      "ok": false,
      "code": "GUI_APP_NOT_RUNNING",
      "mouse_moved": false,
      "executed": false,
      "error": "지정한 대상 앱이 실행 중이 아닙니다."
    ])
    return 1
  }

  let t0 = DispatchTime.now().uptimeNanoseconds
  let appEl = AXUIElementCreateApplication(target.pid)
  let (nodes, _) = collectAXTree(
    appElement: appEl,
    maxDepth: maxDepth,
    maxElements: maxElements,
    windowTitleFilter: nil
  )

  var matchedNode: CollectedAXNode? = nil
  if let ref = targetRef {
    matchedNode = nodes.first { $0.ref == ref }
  } else {
    let qTitle = matchTitle.map { normalizeTextForMatch($0) }
    matchedNode = nodes.first { node in
      let roleOk = matchRole == nil || node.role.caseInsensitiveCompare(matchRole!) == .orderedSame
      if !roleOk { return false }
      guard let qt = qTitle, !qt.isEmpty else { return true }
      return normalizeTextForMatch(node.label) == qt
        || normalizeTextForMatch(node.title) == qt
        || normalizeTextForMatch(node.label).contains(qt)
    }
  }

  guard let node = matchedNode else {
    printJSON([
      "ok": false,
      "code": "GUI_ELEMENT_NOT_FOUND",
      "mouse_moved": false,
      "executed": false,
      "error": "대상 UI 요소를 접근성 트리에서 찾지 못했습니다."
    ])
    return 1
  }

  if node.role == "AXSecureTextField" || node.subrole == "AXSecureTextField" {
    printJSON([
      "ok": false,
      "code": "GUI_UNSAFE_INPUT",
      "mouse_moved": false,
      "executed": false,
      "error": "비밀번호 입력칸(AXSecureTextField)은 자동 조작이 금지되어 있습니다."
    ])
    return 2
  }

  if isSecurityPopupTitle(node.windowTitle) {
    printJSON([
      "ok": false,
      "code": "GUI_APP_FORBIDDEN",
      "mouse_moved": false,
      "executed": false,
      "error": "보안·인증·권한 팝업 창('\(node.windowTitle)')은 자동 조작이 차단됩니다."
    ])
    return 2
  }

  if dryRun {
    let elapsedMs = Double(DispatchTime.now().uptimeNanoseconds - t0) / 1_000_000.0
    printJSON([
      "ok": true,
      "code": "DRY_RUN_OK",
      "action": action,
      "dry_run": true,
      "executed": false,
      "mouse_moved": false,
      "element": node.toDict(),
      "elapsed_ms": (elapsedMs * 100).rounded() / 100
    ])
    return 0
  }

  var axErr: AXError = .success
  switch action {
  case "press", "click":
    axErr = AXUIElementPerformAction(node.element, kAXPressAction as CFString)
  case "confirm":
    axErr = AXUIElementPerformAction(node.element, kAXConfirmAction as CFString)
  case "set-value", "set_value", "fill":
    guard let val = setValue else {
      printJSON(["ok": false, "code": "INVALID_ARGUMENT", "error": "--value is required for set-value"])
      return 1
    }
    axErr = AXUIElementSetAttributeValue(node.element, kAXValueAttribute as CFString, val as CFTypeRef)
  case "focus":
    axErr = AXUIElementSetAttributeValue(node.element, kAXFocusedAttribute as CFString, kCFBooleanTrue)
  default:
    printJSON(["ok": false, "code": "INVALID_ARGUMENT", "error": "Unsupported action: \(action)"])
    return 1
  }

  let elapsedMs = Double(DispatchTime.now().uptimeNanoseconds - t0) / 1_000_000.0
  let ok = (axErr == .success)
  printJSON([
    "ok": ok,
    "code": ok ? "OK" : "GUI_ACTION_FAILED",
    "action": action,
    "ax_error_code": Int(axErr.rawValue),
    "executed": ok,
    "mouse_moved": false,
    "element": node.toDict(),
    "elapsed_ms": (elapsedMs * 100).rounded() / 100
  ])
  return ok ? 0 : 1
}

// MARK: - 5. gui-vision-locate (macOS On-Device Vision ko-KR / en-US OCR Visual Fallback)

func visionRectToTopLeftPx(_ bb: CGRect, imgW: Double, imgH: Double) -> (Double, Double, Double, Double, Double, Double) {
  let px = bb.origin.x * imgW
  let py = (1.0 - bb.origin.y - bb.height) * imgH
  let pw = bb.width * imgW
  let ph = bb.height * imgH
  let cx = px + pw / 2.0
  let cy = py + ph / 2.0
  return (px, py, pw, ph, cx, cy)
}

func round2(_ v: Double) -> Double {
  return (v * 100.0).rounded() / 100.0
}

func runGuiVisionLocate(_ args: [String]) -> Int32 {
  guard !args.isEmpty else {
    printJSON([
      "ok": false,
      "code": "INVALID_ARGUMENT",
      "error": "usage: DesktopGUI gui-vision-locate <image_png> --query <text> [--window-origin-x X --window-origin-y Y --scale S]"
    ])
    return 1
  }

  var imagePath = ""
  var query = ""
  var originX: Double = 0
  var originY: Double = 0
  var scale: Double = 1.0

  var i = 0
  while i < args.count {
    switch args[i] {
    case "--query":
      if i + 1 < args.count {
        query = args[i + 1]
        i += 1
      }
    case "--window-origin-x":
      if i + 1 < args.count, let v = Double(args[i + 1]) {
        originX = v
        i += 1
      }
    case "--window-origin-y":
      if i + 1 < args.count, let v = Double(args[i + 1]) {
        originY = v
        i += 1
      }
    case "--scale":
      if i + 1 < args.count, let v = Double(args[i + 1]), v > 0 {
        scale = v
        i += 1
      }
    default:
      if imagePath.isEmpty && !args[i].hasPrefix("--") {
        imagePath = args[i]
      }
    }
    i += 1
  }

  guard !imagePath.isEmpty else {
    printJSON(["ok": false, "code": "INVALID_ARGUMENT", "error": "image path is required"])
    return 1
  }

  let url = URL(fileURLWithPath: imagePath)
  guard let src = CGImageSourceCreateWithURL(url as CFURL, nil),
        let cgImage = CGImageSourceCreateImageAtIndex(src, 0, nil) else {
    printJSON(["ok": false, "code": "IMAGE_LOAD_FAILED", "error": "cannot load image", "path": imagePath])
    return 1
  }

  let imgW = Double(cgImage.width)
  let imgH = Double(cgImage.height)
  let t0 = DispatchTime.now().uptimeNanoseconds

  let request = VNRecognizeTextRequest()
  request.recognitionLevel = .accurate
  request.recognitionLanguages = ["ko-KR", "en-US"]
  request.usesLanguageCorrection = true

  let handler = VNImageRequestHandler(cgImage: cgImage, options: [:])
  do {
    try handler.perform([request])
  } catch {
    printJSON(["ok": false, "code": "VISION_FAILED", "error": "Vision OCR failed: \(error)", "path": imagePath])
    return 1
  }

  let observations = request.results ?? []
  // Sort top-to-bottom, left-to-right
  let sorted = observations.sorted { a, b in
    let ay = a.boundingBox.origin.y + a.boundingBox.height
    let by = b.boundingBox.origin.y + b.boundingBox.height
    if abs(ay - by) > 0.02 {
      return ay > by
    }
    return a.boundingBox.origin.x < b.boundingBox.origin.x
  }

  let qNorm = normalizeTextForMatch(query)
  let qCompact = compactTextForMatch(query)

  var allElements: [[String: Any]] = []
  var matches: [[String: Any]] = []

  for (idx, obs) in sorted.enumerated() {
    guard let top = obs.topCandidates(1).first else { continue }
    let text = top.string
    let conf = Double(top.confidence)
    let (px, py, pw, ph, cx, cy) = visionRectToTopLeftPx(obs.boundingBox, imgW: imgW, imgH: imgH)
    let ref = "@v\(idx + 1)"

    let elemDict: [String: Any] = [
      "ref": ref,
      "text": text,
      "confidence": round2(conf),
      "bbox_px": ["x": round2(px), "y": round2(py), "width": round2(pw), "height": round2(ph)],
      "center_px": ["cx": round2(cx), "cy": round2(cy)],
      "center_screen": ["x": round2(originX + cx / scale), "y": round2(originY + cy / scale)]
    ]
    allElements.append(elemDict)

    guard !qNorm.isEmpty else { continue }

    let tNorm = normalizeTextForMatch(text)
    let tCompact = compactTextForMatch(text)

    var score: Double = 0
    var matchType = ""
    var refinedBB = obs.boundingBox

    if tNorm == qNorm {
      score = 1.0
      matchType = "exact"
    } else if tCompact == qCompact {
      score = 0.98
      matchType = "exact_compact"
    } else if let range = text.range(of: query, options: [.caseInsensitive, .diacriticInsensitive]) {
      score = 0.92
      matchType = "substring"
      if let subBox = try? top.boundingBox(for: range)?.boundingBox {
        refinedBB = subBox
      }
    } else if tCompact.contains(qCompact) {
      score = 0.88
      matchType = "compact_substring"
      // Attempt character-index mapping back into original string for tight sub-range box
      let queryChars = Array(qCompact)
      let origIndices = text.indices.filter { !text[$0].isWhitespace }
      let origChars = origIndices.map { String(text[$0]).precomposedStringWithCanonicalMapping.lowercased() }
      if queryChars.count <= origChars.count {
        for start in 0...(origChars.count - queryChars.count) {
          let slice = origChars[start..<(start + queryChars.count)].joined()
          if slice == qCompact {
            let rStart = origIndices[start]
            let rEnd = text.index(after: origIndices[start + queryChars.count - 1])
            if let subBox = try? top.boundingBox(for: rStart..<rEnd)?.boundingBox {
              refinedBB = subBox
            }
            break
          }
        }
      }
    }

    if score > 0 {
      let (mpx, mpy, mpw, mph, mcx, mcy) = visionRectToTopLeftPx(refinedBB, imgW: imgW, imgH: imgH)
      matches.append([
        "ref": ref,
        "text": text,
        "query": query,
        "match_type": matchType,
        "score": round2(score),
        "confidence": round2(conf),
        "bbox_px": ["x": round2(mpx), "y": round2(mpy), "width": round2(mpw), "height": round2(mph)],
        "center_px": ["cx": round2(mcx), "cy": round2(mcy)],
        "center_screen": ["x": round2(originX + mcx / scale), "y": round2(originY + mcy / scale)]
      ])
    }
  }

  matches.sort { a, b in
    let sa = (a["score"] as? Double) ?? 0
    let sb = (b["score"] as? Double) ?? 0
    if sa != sb { return sa > sb }
    let ca = (a["confidence"] as? Double) ?? 0
    let cb = (b["confidence"] as? Double) ?? 0
    return ca > cb
  }

  let elapsedMs = Double(DispatchTime.now().uptimeNanoseconds - t0) / 1_000_000.0
  let bestMatch: Any = matches.first ?? NSNull()
  let found = query.isEmpty ? true : !matches.isEmpty

  var out: [String: Any] = [
    "ok": found,
    "code": found ? "OK" : "GUI_ELEMENT_NOT_FOUND",
    "engine": "macOS Vision (ko-KR, en-US)",
    "path": imagePath,
    "query": query,
    "image_size": ["width": Int(imgW), "height": Int(imgH)],
    "scale": scale,
    "element_count": allElements.count,
    "match_count": matches.count,
    "matched": bestMatch,
    "matches": matches,
    "all_elements": allElements,
    "elapsed_ms": round2(elapsedMs)
  ]
  if !found {
    out["error"] = "이미지에서 '\(query)' 텍스트 버튼을 찾지 못했습니다."
  }
  printJSON(out)
  return found ? 0 : 1
}

// MARK: - 6. gui-render-fixture (Isolated CoreGraphics Legacy Canvas Renderer for Safe Verification)

func parseHexColor(_ hex: String) -> (CGFloat, CGFloat, CGFloat, CGFloat) {
  let clean = hex.trimmingCharacters(in: CharacterSet(charactersIn: "# "))
  guard clean.count == 6, let val = UInt64(clean, radix: 16) else {
    return (0.94, 0.95, 0.97, 1.0)
  }
  let r = CGFloat((val >> 16) & 0xFF) / 255.0
  let g = CGFloat((val >> 8) & 0xFF) / 255.0
  let b = CGFloat(val & 0xFF) / 255.0
  return (r, g, b, 1.0)
}

func runGuiRenderFixture(_ args: [String]) -> Int32 {
  var outPath = ""
  var specPath = ""

  var i = 0
  while i < args.count {
    switch args[i] {
    case "--out":
      if i + 1 < args.count {
        outPath = args[i + 1]
        i += 1
      }
    case "--spec-json":
      if i + 1 < args.count {
        specPath = args[i + 1]
        i += 1
      }
    default:
      break
    }
    i += 1
  }

  guard !outPath.isEmpty, !specPath.isEmpty,
        let data = try? Data(contentsOf: URL(fileURLWithPath: specPath)),
        let spec = try? JSONSerialization.jsonObject(with: data) as? [String: Any] else {
    printJSON(["ok": false, "code": "INVALID_ARGUMENT", "error": "usage: DesktopGUI gui-render-fixture --out <png> --spec-json <json>"])
    return 1
  }

  let width = (spec["width"] as? Int) ?? 900
  let height = (spec["height"] as? Int) ?? 600
  let windowTitle = (spec["window_title"] as? String) ?? "학사 성적 관리 v2.1"
  let buttons = (spec["buttons"] as? [[String: Any]]) ?? []
  let labels = (spec["labels"] as? [[String: Any]]) ?? []

  let colorSpace = CGColorSpaceCreateDeviceRGB()
  guard let ctx = CGContext(
    data: nil,
    width: width,
    height: height,
    bitsPerComponent: 8,
    bytesPerRow: width * 4,
    space: colorSpace,
    bitmapInfo: CGImageAlphaInfo.premultipliedLast.rawValue
  ) else {
    printJSON(["ok": false, "code": "CONTEXT_CREATE_FAILED", "error": "failed to create CGContext"])
    return 1
  }

  // Flip coordinate system to top-left origin for intuitive drawing, then restore per-text draw
  // Actually CoreText draws upright in standard bottom-left CGContext, so let's keep bottom-left
  // and convert every top-left rect (x, y, w, h) via cy_bl = height - y - h.
  func toBL(_ x: Double, _ y: Double, _ w: Double, _ h: Double) -> CGRect {
    return CGRect(x: x, y: Double(height) - y - h, width: w, height: h)
  }

  // Background fill (legacy neutral desktop app window)
  ctx.setFillColor(red: 0.96, green: 0.97, blue: 0.98, alpha: 1.0)
  ctx.fill(CGRect(x: 0, y: 0, width: width, height: height))

  // Title bar
  let titleBarRect = toBL(0, 0, Double(width), 52)
  ctx.setFillColor(red: 0.16, green: 0.22, blue: 0.33, alpha: 1.0)
  ctx.fill(titleBarRect)

  func drawCenteredText(_ text: String, in rectBL: CGRect, fontSize: CGFloat, colorHex: String, bold: Bool = true) {
    let (r, g, b, a) = parseHexColor(colorHex)
    let fontName: CFString = bold ? ("AppleSDGothicNeo-Bold" as CFString) : ("AppleSDGothicNeo-Regular" as CFString)
    let font = CTFontCreateWithName(fontName, fontSize, nil)
    let cgColor = CGColor(colorSpace: colorSpace, components: [r, g, b, a])!
    let attrs: [NSAttributedString.Key: Any] = [
      NSAttributedString.Key(kCTFontAttributeName as String): font,
      NSAttributedString.Key(kCTForegroundColorAttributeName as String): cgColor
    ]
    let attrStr = NSAttributedString(string: text, attributes: attrs)
    let line = CTLineCreateWithAttributedString(attrStr)
    var ascent: CGFloat = 0
    var descent: CGFloat = 0
    var leading: CGFloat = 0
    let textWidth = CGFloat(CTLineGetTypographicBounds(line, &ascent, &descent, &leading))
    let tx = rectBL.origin.x + (rectBL.size.width - textWidth) / 2.0
    let ty = rectBL.origin.y + (rectBL.size.height - (ascent + descent)) / 2.0 + descent
    ctx.textMatrix = .identity
    ctx.textPosition = CGPoint(x: tx, y: ty)
    CTLineDraw(line, ctx)
  }

  drawCenteredText(windowTitle, in: titleBarRect, fontSize: 22, colorHex: "#FFFFFF", bold: true)

  // Optional static labels
  for lbl in labels {
    let text = (lbl["text"] as? String) ?? ""
    let x = (lbl["x"] as? Double) ?? 40
    let y = (lbl["y"] as? Double) ?? 80
    let w = (lbl["w"] as? Double) ?? 300
    let h = (lbl["h"] as? Double) ?? 36
    let color = (lbl["text_color"] as? String) ?? "#1F2937"
    let fs = CGFloat((lbl["font_size"] as? Double) ?? 20)
    drawCenteredText(text, in: toBL(x, y, w, h), fontSize: fs, colorHex: color, bold: false)
  }

  // Custom-drawn canvas buttons (invisible to AXUIElement in legacy apps!)
  var groundTruth: [[String: Any]] = []
  for btn in buttons {
    let text = (btn["text"] as? String) ?? ""
    let x = (btn["x"] as? Double) ?? 60
    let y = (btn["y"] as? Double) ?? 150
    let w = (btn["w"] as? Double) ?? 220
    let h = (btn["h"] as? Double) ?? 64
    let fillHex = (btn["bg"] as? String) ?? "#2563EB"
    let borderHex = (btn["border"] as? String) ?? "#1E40AF"
    let textHex = (btn["fg"] as? String) ?? "#FFFFFF"
    let fs = CGFloat((btn["font_size"] as? Double) ?? 24)

    let rectBL = toBL(x, y, w, h)
    let path = CGPath(roundedRect: rectBL, cornerWidth: 10, cornerHeight: 10, transform: nil)
    let (fr, fg, fb, fa) = parseHexColor(fillHex)
    ctx.setFillColor(red: fr, green: fg, blue: fb, alpha: fa)
    ctx.addPath(path)
    ctx.fillPath()

    let (br, bg, bb, ba) = parseHexColor(borderHex)
    ctx.setStrokeColor(red: br, green: bg, blue: bb, alpha: ba)
    ctx.setLineWidth(2.0)
    ctx.addPath(path)
    ctx.strokePath()

    drawCenteredText(text, in: rectBL, fontSize: fs, colorHex: textHex, bold: true)

    groundTruth.append([
      "text": text,
      "bbox_px": ["x": round2(x), "y": round2(y), "width": round2(w), "height": round2(h)],
      "center_px": ["cx": round2(x + w / 2.0), "cy": round2(y + h / 2.0)]
    ])
  }

  guard let img = ctx.makeImage() else {
    printJSON(["ok": false, "code": "IMAGE_RENDER_FAILED", "error": "ctx.makeImage() returned nil"])
    return 1
  }

  let outURL = URL(fileURLWithPath: outPath)
  try? FileManager.default.createDirectory(at: outURL.deletingLastPathComponent(), withIntermediateDirectories: true)
  guard let dest = CGImageDestinationCreateWithURL(outURL as CFURL, UTType.png.identifier as CFString, 1, nil) else {
    printJSON(["ok": false, "code": "PNG_WRITE_FAILED", "error": "CGImageDestinationCreateWithURL failed"])
    return 1
  }
  CGImageDestinationAddImage(dest, img, nil)
  guard CGImageDestinationFinalize(dest) else {
    printJSON(["ok": false, "code": "PNG_WRITE_FAILED", "error": "CGImageDestinationFinalize failed"])
    return 1
  }

  let pngData = (try? Data(contentsOf: outURL)) ?? Data()
  printJSON([
    "ok": true,
    "path": outPath,
    "sha256": sha256HexData(pngData),
    "size_bytes": pngData.count,
    "image_size": ["width": width, "height": height],
    "ground_truth": groundTruth
  ])
  return 0
}

// MARK: - 7. gui-capture (Safe Single-Window PNG Capture with Hard-Block Enforcement)

func runGuiCapture(_ args: [String]) -> Int32 {
  var windowId: Int? = nil
  var outPath = ""

  var i = 0
  while i < args.count {
    switch args[i] {
    case "--window-id":
      if i + 1 < args.count, let v = Int(args[i + 1]) {
        windowId = v
        i += 1
      }
    case "--out":
      if i + 1 < args.count {
        outPath = args[i + 1]
        i += 1
      }
    default:
      break
    }
    i += 1
  }

  guard let wid = windowId, !outPath.isEmpty else {
    printJSON([
      "ok": false,
      "code": "INVALID_ARGUMENT",
      "error": "usage: DesktopGUI gui-capture --window-id <id> --out <png_path>"
    ])
    return 1
  }

  // Verify window owner against hard-block BEFORE capturing
  if let rawList = CGWindowListCopyWindowInfo([.optionAll, .excludeDesktopElements], kCGNullWindowID) as? [[String: Any]] {
    if let win = rawList.first(where: { (($0[kCGWindowNumber as String] as? NSNumber)?.intValue ?? -1) == wid }) {
      let ownerPid = pid_t((win[kCGWindowOwnerPID as String] as? NSNumber)?.int32Value ?? 0)
      let running = NSRunningApplication(processIdentifier: ownerPid)
      let bundleId = running?.bundleIdentifier ?? ""
      let appName = running?.localizedName ?? (win[kCGWindowOwnerName as String] as? String ?? "")
      let title = (win[kCGWindowName as String] as? String) ?? ""
      let (blockKind, blockReason) = classifyHardBlock(pid: ownerPid, bundleId: bundleId, appName: appName)
      if blockKind != .allowed {
        printJSON(["ok": false, "code": blockKind.rawValue, "error": blockReason])
        return 2
      }
      if isSecurityPopupTitle(title) {
        printJSON(["ok": false, "code": "GUI_APP_FORBIDDEN", "error": "보안 팝업 창 캡처는 차단됩니다."])
        return 2
      }
    }
  }

  guard CGPreflightScreenCaptureAccess() else {
    printJSON([
      "ok": false,
      "code": "SCREEN_CAPTURE_PERMISSION_REQUIRED",
      "error": "화면 기록(Screen Recording) 권한이 필요합니다."
    ])
    return 0
  }

  let outURL = URL(fileURLWithPath: outPath)
  try? FileManager.default.createDirectory(at: outURL.deletingLastPathComponent(), withIntermediateDirectories: true)

  let proc = Process()
  proc.executableURL = URL(fileURLWithPath: "/usr/sbin/screencapture")
  proc.arguments = ["-l", String(wid), "-x", "-o", outPath]
  let errPipe = Pipe()
  proc.standardError = errPipe
  do {
    try proc.run()
    proc.waitUntilExit()
  } catch {
    printJSON(["ok": false, "code": "CAPTURE_FAILED", "error": "screencapture launch failed: \(error)"])
    return 1
  }

  guard proc.terminationStatus == 0,
        let data = try? Data(contentsOf: outURL), !data.isEmpty else {
    let errText = String(data: errPipe.fileHandleForReading.readDataToEndOfFile(), encoding: .utf8) ?? ""
    printJSON(["ok": false, "code": "CAPTURE_FAILED", "error": errText.isEmpty ? "screencapture failed" : errText])
    return 1
  }

  printJSON([
    "ok": true,
    "code": "OK",
    "window_id": wid,
    "path": outPath,
    "sha256": sha256HexData(data),
    "size_bytes": data.count
  ])
  return 0
}
// Subcommands are dispatched from SallimNative.main() in sallim_native.swift.
