import AppKit
import AVFoundation
import CoreImage
import Darwin
import Foundation
import Speech
import WebKit

private let kActivateNotification = Notification.Name("app.kordel.desktop.activate")
private let kBrand = Bundle.main.object(forInfoDictionaryKey: "CFBundleDisplayName") as? String ?? "Kordel"

private func sallimStateDir() -> URL {
  let home = FileManager.default.homeDirectoryForCurrentUser
  var dir = home.appendingPathComponent(".sallim", isDirectory: true)
  if let other = ProcessInfo.processInfo.environment["SALLIM_STATE_DIR"], other.hasPrefix("/") {
    dir = URL(fileURLWithPath: other, isDirectory: true)
  }
  try? FileManager.default.createDirectory(at: dir, withIntermediateDirectories: true)
  return dir
}

private func jsStringLiteral(_ text: String) -> String {
  if let data = try? JSONSerialization.data(withJSONObject: [text]),
     let arr = String(data: data, encoding: .utf8),
     arr.count >= 2 {
    return String(arr.dropFirst().dropLast())
  }
  return "\"\""
}

private func jsArrayLiteral(_ items: [String]) -> String {
  if let data = try? JSONSerialization.data(withJSONObject: items),
     let str = String(data: data, encoding: .utf8) {
    return str
  }
  return "[]"
}

private struct ReadyHandshake: Decodable {
  let pid: Int32
  let port: Int
  let base_url: String
  let token: String
  let csrf_token: String?
  let matter_id: String?
}

private struct RuntimeFile: Decodable {
  let pid: Int32
  let port: Int
  let base_url: String
}

// MARK: - Live On-Device Korean Dictation Engine
@MainActor
final class LiveMicController {
  private let audioEngine = AVAudioEngine()
  private var recognitionRequest: SFSpeechAudioBufferRecognitionRequest?
  private var recognitionTask: SFSpeechRecognitionTask?
  private let recognizer = SFSpeechRecognizer(locale: Locale(identifier: "ko-KR"))
  private var isRecording = false

  var onPartial: ((String) -> Void)?
  var onFinal: ((String) -> Void)?
  var onBlocked: (() -> Void)?

  func start() {
    if isRecording { return }
    SFSpeechRecognizer.requestAuthorization { [weak self] authStatus in
      guard authStatus == .authorized else {
        DispatchQueue.main.async {
          self?.onFinal?("")
        }
        return
      }
      AVCaptureDevice.requestAccess(for: .audio) { granted in
        guard granted else {
          DispatchQueue.main.async {
            self?.onFinal?("")
          }
          return
        }
        DispatchQueue.main.async {
          self?.beginCapture()
        }
      }
    }
  }

  private func beginCapture() {
    guard !isRecording, let recognizer = recognizer, recognizer.isAvailable else { return }
    // 기기 내 받아쓰기 미지원 시 네트워크 폴백 없이 명시 거절
    guard recognizer.supportsOnDeviceRecognition else {
      onBlocked?()
      return
    }
    stop()

    let req = SFSpeechAudioBufferRecognitionRequest()
    req.shouldReportPartialResults = true
    req.requiresOnDeviceRecognition = true
    recognitionRequest = req

    let inputNode = audioEngine.inputNode
    let format = inputNode.outputFormat(forBus: 0)
    inputNode.removeTap(onBus: 0)
    inputNode.installTap(onBus: 0, bufferSize: 1024, format: format) { buffer, _ in
      req.append(buffer)
    }

    audioEngine.prepare()
    do {
      try audioEngine.start()
      isRecording = true
    } catch {
      inputNode.removeTap(onBus: 0)
      recognitionRequest = nil
      return
    }

    recognitionTask = recognizer.recognitionTask(with: req) { [weak self] result, error in
      guard let self = self else { return }
      if let res = result {
        let txt = res.bestTranscription.formattedString
        DispatchQueue.main.async {
          if res.isFinal {
            self.onFinal?(txt)
            self.stop()
          } else {
            self.onPartial?(txt)
          }
        }
      } else if error != nil {
        DispatchQueue.main.async {
          self.stop()
        }
      }
    }
  }

  func stop() {
    if audioEngine.isRunning {
      audioEngine.stop()
    }
    audioEngine.inputNode.removeTap(onBus: 0)
    recognitionRequest?.endAudio()
    recognitionTask?.cancel()
    recognitionRequest = nil
    recognitionTask = nil
    isRecording = false
  }
}

// MARK: - Keychain Desk (VaultLine socketpair: secrets stay in app Keychain)
final class VaultLine {
  private let mine: Int32
  let childEnd: FileHandle

  init?() {
    var pair: [Int32] = [-1, -1]
    guard socketpair(AF_UNIX, SOCK_STREAM, 0, &pair) == 0 else { return nil }
    mine = pair[0]
    _ = fcntl(mine, F_SETFD, FD_CLOEXEC)
    childEnd = FileHandle(fileDescriptor: pair[1], closeOnDealloc: true)
  }

  func serve() {
    let fd = mine
    Thread.detachNewThread {
      var buf = Data()
      var chunk = [UInt8](repeating: 0, count: 65536)
      while true {
        let n = read(fd, &chunk, chunk.count)
        if n <= 0 { break }
        buf.append(contentsOf: chunk[0..<n])
        while let nl = buf.firstIndex(of: 0x0A) {
          let line = buf[buf.startIndex..<nl]
          buf = Data(buf[buf.index(after: nl)...])
          guard let msg = (try? JSONSerialization.jsonObject(with: line)) as? [String: Any] else { continue }
          let reply = VaultDesk.handle(msg, dialog: { spec in
            try DispatchQueue.main.sync { try MainActor.assumeIsolated { try KeyDialog.run(spec) } }
          })
          guard var out = try? JSONSerialization.data(withJSONObject: reply, options: [.withoutEscapingSlashes]) else { continue }
          out.append(0x0A)
          out.withUnsafeBytes { p in
            var sent = 0
            while sent < p.count {
              let w = write(fd, p.baseAddress! + sent, p.count - sent)
              if w <= 0 { return }
              sent += w
            }
          }
        }
      }
      close(fd)
    }
  }
}

// MARK: - Maru Background Daemon Manager (Zero Terminal · Pipe Token Handshake)
final class MaruDaemonController {
  private var proc: Process?
  private var vault: VaultLine?
  private(set) var baseURL: String = ""
  private(set) var sessionToken: String = ""
  private(set) var daemonPID: Int32 = 0
  private var ownsDaemon = false

  private func findRuntimeRoot() -> URL {
    if let resURL = Bundle.main.resourceURL {
      let marker = resURL.appendingPathComponent("runtime_root.txt")
      if let raw = try? String(contentsOf: marker, encoding: .utf8) {
        let trimmed = raw.trimmingCharacters(in: .whitespacesAndNewlines)
        if !trimmed.isEmpty, FileManager.default.fileExists(atPath: trimmed) {
          return URL(fileURLWithPath: trimmed, isDirectory: true)
        }
      }
    }
    // Fallback: two levels above dist/살림.app -> repo root
    let bundleDir = Bundle.main.bundleURL.deletingLastPathComponent()
    let candidate = bundleDir.deletingLastPathComponent()
    if FileManager.default.fileExists(atPath: candidate.appendingPathComponent("sallim_os").path) {
      return candidate
    }
    return bundleDir
  }

  private func findPythonLaunch(root: URL) -> (String, [String]) {
    let home = FileManager.default.homeDirectoryForCurrentUser.path
    let uvCandidates = [
      "\(home)/.local/bin/uv",
      "/opt/homebrew/bin/uv",
      "/usr/local/bin/uv"
    ]
    for uv in uvCandidates where FileManager.default.isExecutableFile(atPath: uv) {
      return (uv, ["run", "--no-project", "--python", "3.12", "python", "-P", "-B", "-m", "sallim_os.maru"])
    }
    let pyCandidates = ["/opt/homebrew/bin/python3", "/usr/local/bin/python3", "/usr/bin/python3"]
    for py in pyCandidates where FileManager.default.isExecutableFile(atPath: py) {
      return (py, ["-B", "-m", "sallim_os.maru"])
    }
    return ("/usr/bin/python3", ["-B", "-m", "sallim_os.maru"])
  }

  private func tryReuseRunningDaemon() -> Bool {
    let stateDir = sallimStateDir()
    let rtFile = stateDir.appendingPathComponent("maru_runtime.json")
    let keyFile = stateDir.appendingPathComponent("maru_session.key")
    guard let rtData = try? Data(contentsOf: rtFile),
          let rt = try? JSONDecoder().decode(RuntimeFile.self, from: rtData),
          let savedToken = try? String(contentsOf: keyFile, encoding: .utf8)
            .trimmingCharacters(in: .whitespacesAndNewlines),
          !savedToken.isEmpty else {
      return false
    }
    guard kill(rt.pid, 0) == 0 else { return false }

    // Synchronous quick health probe
    guard let url = URL(string: "\(rt.base_url)/api/health") else { return false }
    var req = URLRequest(url: url, timeoutInterval: 1.5)
    req.setValue(savedToken, forHTTPHeaderField: "X-Kordel-Token")
    let sema = DispatchSemaphore(value: 0)
    var healthy = false
    URLSession.shared.dataTask(with: req) { _, resp, _ in
      if let http = resp as? HTTPURLResponse, http.statusCode == 200 {
        healthy = true
      }
      sema.signal()
    }.resume()
    _ = sema.wait(timeout: .now() + 2.0)

    if healthy {
      self.baseURL = rt.base_url
      self.sessionToken = savedToken
      self.daemonPID = rt.pid
      self.ownsDaemon = false
      return true
    }
    return false
  }

  func ensureStarted() -> Bool {
    if !baseURL.isEmpty && !sessionToken.isEmpty { return true }
    if tryReuseRunningDaemon() { return true }

    let root = findRuntimeRoot()
    let (exe, baseArgs) = findPythonLaunch(root: root)
    let stateDir = sallimStateDir()
    let dbPath = stateDir.appendingPathComponent("ledger.db").path
    let rtPath = stateDir.appendingPathComponent("maru_runtime.json").path

    let p = Process()
    p.executableURL = URL(fileURLWithPath: exe)
    p.arguments = baseArgs + ["--daemon", "--port", "0", "--db", dbPath, "--runtime-file", rtPath]
    p.currentDirectoryURL = root

    var env = ProcessInfo.processInfo.environment
    let existingPyPath = env["PYTHONPATH"] ?? ""
    env["PYTHONPATH"] = existingPyPath.isEmpty ? root.path : "\(root.path):\(existingPyPath)"
    env["PYTHONUNBUFFERED"] = "1"
    if let resURL = Bundle.main.resourceURL {
      let appleBin = resURL.appendingPathComponent("apple-llm").path
      if FileManager.default.isExecutableFile(atPath: appleBin) {
        env["KORDEL_APPLE_LLM"] = appleBin
      }
    }
    if let line = VaultLine() {
      p.standardInput = line.childEnd
      env["KORDEL_VAULT_FD"] = "0"
      vault = line
    }
    p.environment = env

    let stdoutPipe = Pipe()
    let stderrPipe = Pipe()
    p.standardOutput = stdoutPipe
    p.standardError = stderrPipe

    do {
      try p.run()
    } catch {
      return false
    }
    self.proc = p
    self.ownsDaemon = true
    if let line = vault {
      try? line.childEnd.close()
      line.serve()
    }

    // Read READY JSON line from stdout pipe (never passed on CLI args or env)
    let fh = stdoutPipe.fileHandleForReading
    var buffer = Data()
    let deadline = Date().addingTimeInterval(15.0)
    while Date() < deadline {
      let chunk = fh.availableData
      if chunk.isEmpty {
        if !p.isRunning { break }
        Thread.sleep(forTimeInterval: 0.05)
        continue
      }
      buffer.append(chunk)
      if let str = String(data: buffer, encoding: .utf8),
         let range = str.range(of: "READY "),
         let nl = str[range.upperBound...].firstIndex(of: "\n") {
        let jsonStr = String(str[range.upperBound..<nl])
        if let jsonData = jsonStr.data(using: .utf8),
           let hs = try? JSONDecoder().decode(ReadyHandshake.self, from: jsonData) {
          self.baseURL = hs.base_url
          self.sessionToken = hs.token
          self.daemonPID = hs.pid
          let keyFile = stateDir.appendingPathComponent("maru_session.key")
          try? hs.token.write(to: keyFile, atomically: true, encoding: .utf8)
          try? FileManager.default.setAttributes([.posixPermissions: 0o600], ofItemAtPath: keyFile.path)
          return true
        }
      }
    }
    stop()
    return false
  }

  func initialURL() -> URL? {
    guard !baseURL.isEmpty, !sessionToken.isEmpty else { return nil }
    var comps = URLComponents(string: baseURL)
    comps?.path = "/"
    comps?.queryItems = [URLQueryItem(name: "token", value: sessionToken)]
    return comps?.url
  }

  func postAPI(path: String, body: [String: Any] = [:]) {
    guard let url = URL(string: "\(baseURL)\(path)"), !sessionToken.isEmpty else { return }
    var req = URLRequest(url: url, timeoutInterval: 5.0)
    req.httpMethod = "POST"
    req.setValue(sessionToken, forHTTPHeaderField: "X-Kordel-Token")
    req.setValue("application/json", forHTTPHeaderField: "Content-Type")
    req.httpBody = try? JSONSerialization.data(withJSONObject: body)
    URLSession.shared.dataTask(with: req).resume()
  }

  func stop() {
    if ownsDaemon {
      if let p = proc, p.isRunning {
        kill(p.processIdentifier, SIGTERM)
        let waitUntil = Date().addingTimeInterval(2.5)
        while p.isRunning && Date() < waitUntil {
          Thread.sleep(forTimeInterval: 0.05)
        }
        if p.isRunning {
          p.terminate()
        }
      }
      let keyFile = sallimStateDir().appendingPathComponent("maru_session.key")
      try? FileManager.default.removeItem(at: keyFile)
    }
    proc = nil
  }
}

// MARK: - Main App Delegate (Window + WKWebView + Menubar + Bridge)
@MainActor
final class SallimAppDelegate: NSObject, NSApplicationDelegate, NSWindowDelegate, WKScriptMessageHandler, WKUIDelegate {
  private var window: NSWindow?
  private var webView: WKWebView?
  private var loungeWindow: NSWindow?
  private var loungeWebView: WKWebView?
  private var statusItem: NSStatusItem?
  private let daemon = MaruDaemonController()
  private let mic = LiveMicController()
  private let tts = AVSpeechSynthesizer()
  private var lockFD: Int32 = -1

  func acquireSingleInstanceLock() -> Bool {
    let lockPath = sallimStateDir().appendingPathComponent("app.lock").path
    let fd = open(lockPath, O_CREAT | O_RDWR, 0o600)
    if fd < 0 { return true }
    if flock(fd, LOCK_EX | LOCK_NB) != 0 {
      close(fd)
      return false
    }
    lockFD = fd
    return true
  }

  func applicationDidFinishLaunching(_ notification: Notification) {
    if !acquireSingleInstanceLock() {
      DistributedNotificationCenter.default().post(name: kActivateNotification, object: nil)
      NSApp.terminate(nil)
      return
    }

    NSApp.setActivationPolicy(.regular)
    DistributedNotificationCenter.default().addObserver(
      self,
      selector: #selector(handleExternalActivate),
      name: kActivateNotification,
      object: nil
    )

    setupStatusMenu()
    setupMainWindow()

    mic.onPartial = { [weak self] text in
      self?.evalJS("window.__onMicPartial && window.__onMicPartial(\(jsStringLiteral(text)));")
    }
    mic.onFinal = { [weak self] text in
      self?.evalJS("window.__onMicFinal && window.__onMicFinal(\(jsStringLiteral(text)));")
    }
    mic.onBlocked = { [weak self] in
      let why = "이 맥에서는 음성을 기기 안에서 글자로 바꿀 수 없어 듣지 않았습니다. 글로 적어 주세요."
      self?.evalJS("window.__onMicFinal && window.__onMicFinal(''); var el=document.getElementById('voiceStatus'); if(el) el.textContent = \(jsStringLiteral(why));")
    }

    if daemon.ensureStarted(), let url = daemon.initialURL() {
      webView?.load(URLRequest(url: url))
      showMainWindow()
    } else {
      let alert = NSAlert()
      alert.messageText = "\(kBrand) 마루 서버를 시작할 수 없습니다"
      alert.informativeText = "Python 3.12 또는 프로젝트 경로(runtime_root.txt)를 확인해 주세요."
      alert.alertStyle = .critical
      alert.runModal()
      NSApp.terminate(nil)
    }
  }

  func applicationShouldHandleReopen(_ sender: NSApplication, hasVisibleWindows flag: Bool) -> Bool {
    showMainWindow()
    return true
  }

  func applicationWillTerminate(_ notification: Notification) {
    mic.stop()
    tts.stopSpeaking(at: .immediate)
    daemon.stop()
    if lockFD >= 0 {
      flock(lockFD, LOCK_UN)
      close(lockFD)
      lockFD = -1
    }
  }

  func windowShouldClose(_ sender: NSWindow) -> Bool {
    // 창만 숨기고 백그라운드 데몬과 아이폰 연결은 유지
    sender.orderOut(nil)
    return false
  }

  private func setupMainWindow() {
    let cfg = WKWebViewConfiguration()
    let ucc = WKUserContentController()
    ucc.add(self, name: "kordelBridge")
    ucc.add(self, name: "sallimBridge")
    cfg.userContentController = ucc

    let frame = NSRect(x: 0, y: 0, width: 1280, height: 860)
    let wv = WKWebView(frame: frame, configuration: cfg)
    wv.autoresizingMask = [.width, .height]
    wv.uiDelegate = self

    let win = NSWindow(
      contentRect: frame,
      styleMask: [.titled, .closable, .miniaturizable, .resizable],
      backing: .buffered,
      defer: false
    )
    win.title = kBrand
    win.center()
    win.delegate = self
    win.contentView = wv

    self.webView = wv
    self.window = win
  }

  private func setupStatusMenu() {
    let item = NSStatusBar.system.statusItem(withLength: NSStatusItem.variableLength)
    item.button?.title = kBrand
    let menu = NSMenu()
    menu.addItem(NSMenuItem(title: "Kordel 창 열기", action: #selector(menuOpenMaru), keyEquivalent: "o"))
    menu.addItem(NSMenuItem(title: "🧠 두뇌 연결 센터", action: #selector(menuOpenBrains), keyEquivalent: "b"))
    menu.addItem(NSMenuItem(title: "🎙️ 바로 말하기", action: #selector(menuQuickVoice), keyEquivalent: ""))
    menu.addItem(NSMenuItem(title: "📱 아이폰 QR 연결", action: #selector(menuMobileQR), keyEquivalent: ""))
    menu.addItem(NSMenuItem(title: "📂 폴더 색인 추가…", action: #selector(menuPickFolder), keyEquivalent: ""))
    menu.addItem(NSMenuItem(title: "🔒 모바일 연결 모두 끊기", action: #selector(menuRevokeMobile), keyEquivalent: ""))
    menu.addItem(NSMenuItem.separator())
    menu.addItem(NSMenuItem(title: "\(kBrand) 종료", action: #selector(menuQuit), keyEquivalent: "q"))
    for mi in menu.items { mi.target = self }
    item.menu = menu
    self.statusItem = item
  }

  @objc private func menuOpenBrains() {
    showMainWindow()
    if let url = URL(string: "\(daemon.baseURL)/brains") {
      webView?.load(URLRequest(url: url))
    }
  }

  private func showMainWindow() {
    window?.makeKeyAndOrderFront(nil)
    NSApp.activate(ignoringOtherApps: true)
  }

  private func evalJS(_ script: String) {
    webView?.evaluateJavaScript(script, completionHandler: nil)
  }

  @objc private func handleExternalActivate() {
    showMainWindow()
  }

  @objc private func menuOpenMaru() {
    showMainWindow()
  }

  @objc private func menuQuickVoice() {
    showMainWindow()
    evalJS("window.__onFocusVoice && window.__onFocusVoice();")
  }

  @objc private func menuMobileQR() {
    showMainWindow()
    evalJS("window.__onOpenMobileQR && window.__onOpenMobileQR();")
  }

  @objc private func menuPickFolder() {
    showMainWindow()
    openFolderPicker()
  }

  @objc private func menuRevokeMobile() {
    daemon.postAPI(path: "/api/mobile/revoke-all", body: ["stop_listener": true])
  }

  @objc private func menuQuit() {
    NSApp.terminate(nil)
  }

  private func openLoungeCleanBrowser(urlString: String, title: String, css: String, js: String) {
    guard let url = URL(string: urlString), url.scheme == "https", let host = url.host?.lowercased() else {
      return
    }
    let allowedHosts: Set<String> = [
      "youtube.com", "www.youtube.com", "youtu.be", "www.youtube-nocookie.com",
      "reddit.com", "www.reddit.com", "old.reddit.com", "news.ycombinator.com",
      "threads.net", "www.threads.net", "threads.com", "www.threads.com",
      "instagram.com", "www.instagram.com", "tiktok.com", "www.tiktok.com",
      "netflix.com", "www.netflix.com", "tving.com", "www.tving.com",
    ]
    guard allowedHosts.contains(host) else { return }

    let cfg = WKWebViewConfiguration()
    let ucc = WKUserContentController()
    if !css.isEmpty {
      let cssInjector = "(function(){var s=document.createElement('style');s.id='kordel-native-clean-css';s.textContent=\(jsStringLiteral(css));(document.head||document.documentElement).appendChild(s);})();"
      ucc.addUserScript(WKUserScript(source: cssInjector, injectionTime: .atDocumentStart, forMainFrameOnly: false))
    }
    if !js.isEmpty {
      ucc.addUserScript(WKUserScript(source: js, injectionTime: .atDocumentEnd, forMainFrameOnly: false))
    }
    cfg.userContentController = ucc

    let frame = NSRect(x: 0, y: 0, width: 1040, height: 820)
    let wv = WKWebView(frame: frame, configuration: cfg)
    wv.autoresizingMask = [.width, .height]
    wv.load(URLRequest(url: url))

    if let existing = loungeWindow {
      existing.title = title.isEmpty ? "\(kBrand) 클린 뷰어 · 영상 + 댓글만" : "\(title) · \(kBrand) 클린 뷰어"
      existing.contentView = wv
      existing.makeKeyAndOrderFront(nil)
    } else {
      let win = NSWindow(
        contentRect: frame,
        styleMask: [.titled, .closable, .miniaturizable, .resizable],
        backing: .buffered,
        defer: false
      )
      win.title = title.isEmpty ? "\(kBrand) 클린 뷰어 · 영상 + 댓글만" : "\(title) · \(kBrand) 클린 뷰어"
      win.backgroundColor = NSColor.white
      win.center()
      win.isReleasedWhenClosed = false
      win.contentView = wv
      win.makeKeyAndOrderFront(nil)
      self.loungeWindow = win
    }
    self.loungeWebView = wv
    NSApp.activate(ignoringOtherApps: true)
  }

  private func openFolderPicker() {
    let panel = NSOpenPanel()
    panel.title = "\(kBrand)에 무파괴 색인할 폴더나 문서를 선택하세요"
    panel.canChooseDirectories = true
    panel.canChooseFiles = true
    panel.allowsMultipleSelection = true
    if panel.runModal() == .OK {
      let paths = panel.urls.map { $0.path }
      evalJS("window.__onNativeFoldersPicked && window.__onNativeFoldersPicked(\(jsArrayLiteral(paths)));")
    }
  }

  // MARK: - WKUIDelegate (Minor-1 safe popup fallback for same-origin links/shots)
  func webView(
    _ webView: WKWebView,
    createWebViewWith configuration: WKWebViewConfiguration,
    for navigationAction: WKNavigationAction,
    windowFeatures: WKWindowFeatures
  ) -> WKWebView? {
    if navigationAction.targetFrame == nil,
       let url = navigationAction.request.url {
      if url.absoluteString.hasPrefix(daemon.baseURL) {
        webView.load(navigationAction.request)
      } else if url.scheme == "https" {
        NSWorkspace.shared.open(url)
      }
    }
    return nil
  }

  // MARK: - WKScriptMessageHandler (kordelBridge + sallimBridge)
  func userContentController(_ userContentController: WKUserContentController, didReceive message: WKScriptMessage) {
    guard (message.name == "kordelBridge" || message.name == "sallimBridge"),
          let dict = message.body as? [String: Any],
          let action = dict["action"] as? String else {
      return
    }
    switch action {
    case "pickFolder":
      openFolderPicker()
    case "revealInFinder":
      if let path = dict["path"] as? String, !path.isEmpty {
        let url = URL(fileURLWithPath: path)
        NSWorkspace.shared.activateFileViewerSelecting([url])
      }
    case "micStart":
      mic.start()
    case "micStop":
      mic.stop()
    case "ttsSpeak":
      if let text = dict["text"] as? String, !text.isEmpty {
        tts.stopSpeaking(at: .immediate)
        let utt = AVSpeechUtterance(string: text)
        utt.voice = AVSpeechSynthesisVoice(language: "ko-KR")
        tts.speak(utt)
      }
    case "ttsStop":
      tts.stopSpeaking(at: .immediate)
    case "showMobileQR":
      evalJS("window.__onOpenMobileQR && window.__onOpenMobileQR();")
    case "openLoungeClean":
      if let urlStr = dict["url"] as? String, !urlStr.isEmpty {
        let title = (dict["title"] as? String) ?? ""
        let css = (dict["css"] as? String) ?? ""
        let js = (dict["js"] as? String) ?? ""
        openLoungeCleanBrowser(urlString: urlStr, title: title, css: css, js: js)
      }
    default:
      break
    }
  }
}

@main
struct SallimAppMain {
  static func main() {
    let app = NSApplication.shared
    let delegate = SallimAppDelegate()
    app.delegate = delegate
    app.run()
  }
}
