import AppKit
import AVFoundation
import CoreGraphics
import CoreImage
import CoreText
import CryptoKit
import Foundation
import ImageIO
import PDFKit
import Speech
import UniformTypeIdentifiers
import Vision
import WebKit

func printJSON(_ obj: Any) {
  if let data = try? JSONSerialization.data(
    withJSONObject: obj,
    options: [.sortedKeys, .withoutEscapingSlashes]
  ), let str = String(data: data, encoding: .utf8) {
    print(str)
  } else {
    print("{\"ok\":false,\"error\":\"json_encode_failed\"}")
  }
}

func sha256Hex(_ text: String) -> String {
  let digest = SHA256.hash(data: Data(text.utf8))
  return digest.map { String(format: "%02x", $0) }.joined()
}

func sha256HexData(_ data: Data) -> String {
  let digest = SHA256.hash(data: data)
  return digest.map { String(format: "%02x", $0) }.joined()
}

// MARK: - 1. Vision Korean OCR
func runOCR(_ imagePath: String) -> Int32 {
  let url = URL(fileURLWithPath: imagePath)
  guard let src = CGImageSourceCreateWithURL(url as CFURL, nil),
        let cgImage = CGImageSourceCreateImageAtIndex(src, 0, nil) else {
    printJSON(["ok": false, "error": "cannot_load_image", "path": imagePath])
    return 1
  }

  let request = VNRecognizeTextRequest()
  request.recognitionLevel = .accurate
  request.recognitionLanguages = ["ko-KR", "en-US"]
  request.usesLanguageCorrection = true

  let handler = VNImageRequestHandler(cgImage: cgImage, options: [:])
  do {
    try handler.perform([request])
  } catch {
    printJSON(["ok": false, "error": "vision_failed: \(error)", "path": imagePath])
    return 1
  }

  let observations = request.results ?? []

  // Vision boundingBox origin is bottom-left (y=0 bottom, y=1 top).
  // Convert to top-down reading coordinates (top = 1.0 - maxY), detect 2-column exam gutter,
  // and cluster into visual lines using a strict total ordering (no non-transitive comparator!).
  struct OCRItem {
    let obs: VNRecognizedTextObservation
    let text: String
    let confidence: Double
    let minX: Double
    let maxX: Double
    let midX: Double
    let top: Double
    let midY: Double
    let height: Double
  }

  var items: [OCRItem] = []
  items.reserveCapacity(observations.count)
  for obs in observations {
    guard let topCand = obs.topCandidates(1).first else { continue }
    let bb = obs.boundingBox
    let minX = Double(bb.origin.x)
    let maxX = Double(bb.origin.x + bb.width)
    let top = 1.0 - Double(bb.origin.y + bb.height)
    let midY = 1.0 - Double(bb.origin.y + bb.height * 0.5)
    items.append(OCRItem(
      obs: obs,
      text: topCand.string,
      confidence: Double(topCand.confidence),
      minX: minX,
      maxX: maxX,
      midX: (minX + maxX) * 0.5,
      top: top,
      midY: midY,
      height: Double(bb.height)
    ))
  }

  func sortColumnReadingOrder(_ group: [OCRItem]) -> [OCRItem] {
    guard group.count > 1 else { return group }
    // Strict total order by midY ascending (top -> bottom), tie-break by minX ascending
    let byY = group.sorted { a, b in
      if a.midY != b.midY { return a.midY < b.midY }
      return a.minX < b.minX
    }
    var lines: [[OCRItem]] = []
    var lineMidYs: [Double] = []
    var lineHeights: [Double] = []
    for it in byY {
      if let lastY = lineMidYs.last, let lastH = lineHeights.last {
        let tol = max(0.008, min(lastH, it.height) * 0.55)
        if abs(it.midY - lastY) <= tol {
          lines[lines.count - 1].append(it)
          let cnt = Double(lines[lines.count - 1].count)
          lineMidYs[lineMidYs.count - 1] = (lastY * (cnt - 1.0) + it.midY) / cnt
          lineHeights[lineHeights.count - 1] = max(lastH, it.height)
          continue
        }
      }
      lines.append([it])
      lineMidYs.append(it.midY)
      lineHeights.append(it.height)
    }
    var ordered: [OCRItem] = []
    ordered.reserveCapacity(group.count)
    for line in lines {
      let lr = line.sorted { $0.minX < $1.minX }
      ordered.append(contentsOf: lr)
    }
    return ordered
  }

  // Detect 2-column layout gutter around center (0.38..0.62)
  let bodyItems = items.filter { $0.top >= 0.08 && $0.top <= 0.94 }
  var bestGutter: Double? = nil
  var bestCrossings = Int.max
  var bestDistFromCenter = Double.greatestFiniteMagnitude
  if bodyItems.count >= 8 {
    for step in 40...60 {
      let sx = Double(step) / 100.0
      var leftCnt = 0
      var rightCnt = 0
      var crossCnt = 0
      for it in bodyItems {
        if it.maxX <= sx + 0.015 {
          leftCnt += 1
        } else if it.minX >= sx - 0.015 {
          rightCnt += 1
        } else {
          crossCnt += 1
        }
      }
      let maxAllowedCross = max(3, (bodyItems.count * 15) / 100)
      if leftCnt >= 4 && rightCnt >= 4 && crossCnt <= maxAllowedCross {
        let dist = abs(sx - 0.50)
        if crossCnt < bestCrossings || (crossCnt == bestCrossings && dist < bestDistFromCenter) {
          bestCrossings = crossCnt
          bestDistFromCenter = dist
          bestGutter = sx
        }
      }
    }
  }

  let sortedItems: [OCRItem]
  if let gx = bestGutter {
    var topHeaders: [OCRItem] = []
    var leftCol: [OCRItem] = []
    var rightCol: [OCRItem] = []
    var bottomFooters: [OCRItem] = []
    for it in items {
      let crosses = it.minX < gx - 0.015 && it.maxX > gx + 0.015
      if crosses && it.top < 0.16 {
        topHeaders.append(it)
      } else if crosses && it.top > 0.88 {
        bottomFooters.append(it)
      } else if it.maxX <= gx + 0.02 || (!crosses && it.midX < gx) {
        leftCol.append(it)
      } else if it.minX >= gx - 0.02 || (!crosses && it.midX >= gx) {
        rightCol.append(it)
      } else if it.top < 0.5 {
        topHeaders.append(it)
      } else {
        bottomFooters.append(it)
      }
    }
    sortedItems = sortColumnReadingOrder(topHeaders)
      + sortColumnReadingOrder(leftCol)
      + sortColumnReadingOrder(rightCol)
      + sortColumnReadingOrder(bottomFooters)
  } else {
    sortedItems = sortColumnReadingOrder(items)
  }

  var blocks: [[String: Any]] = []
  for (idx, it) in sortedItems.enumerated() {
    let bb = it.obs.boundingBox
    blocks.append([
      "ord": idx + 1,
      "anchor": "영역 \(idx + 1)줄",
      "text": it.text,
      "confidence": it.confidence,
      "bbox": [
        (bb.origin.x * 1000).rounded() / 1000,
        (bb.origin.y * 1000).rounded() / 1000,
        (bb.width * 1000).rounded() / 1000,
        (bb.height * 1000).rounded() / 1000
      ]
    ])
  }

  printJSON([
    "ok": true,
    "path": imagePath,
    "engine": "macOS Vision (ko-KR, en-US)",
    "columns_detected": bestGutter != nil ? 2 : 1,
    "blocks": blocks
  ])
  return 0
}

// MARK: - 2. PDFKit Korean PDF Extraction
func runPDFText(_ pdfPath: String) -> Int32 {
  let url = URL(fileURLWithPath: pdfPath)
  guard let doc = PDFDocument(url: url) else {
    printJSON(["ok": false, "error": "cannot_load_pdf", "path": pdfPath])
    return 1
  }

  var pages: [[String: Any]] = []
  for i in 0..<doc.pageCount {
    let page = doc.page(at: i)
    let text = page?.string ?? ""
    let bounds = page?.bounds(for: .mediaBox) ?? .zero

    // Also reconstruct strict visual row order (top-down, left-to-right) from PDFKit line selections
    // so wide tables are never split vertically by PDFKit's column heuristic.
    var rowText = text
    if let pg = page, let fullSel = pg.selection(for: bounds) {
      struct PDFLinePiece {
        let text: String
        let top: Double
        let midY: Double
        let minX: Double
        let height: Double
      }
      var pieces: [PDFLinePiece] = []
      let ph = Double(bounds.height)
      for ls in fullSel.selectionsByLine() {
        let s = (ls.string ?? "").trimmingCharacters(in: .whitespacesAndNewlines)
        if s.isEmpty { continue }
        let b = ls.bounds(for: pg)
        let top = ph - Double(b.origin.y + b.height)
        let midY = ph - Double(b.origin.y + b.height * 0.5)
        pieces.append(PDFLinePiece(text: s, top: top, midY: midY, minX: Double(b.origin.x), height: max(4.0, Double(b.height))))
      }
      if !pieces.isEmpty {
        let byY = pieces.sorted { a, b in
          if a.midY != b.midY { return a.midY < b.midY }
          return a.minX < b.minX
        }
        var rows: [[PDFLinePiece]] = []
        var rowMidYs: [Double] = []
        var rowHeights: [Double] = []
        for p in byY {
          if let lastY = rowMidYs.last, let lastH = rowHeights.last {
            let tol = max(3.5, min(lastH, p.height) * 0.55)
            if abs(p.midY - lastY) <= tol {
              rows[rows.count - 1].append(p)
              let cnt = Double(rows[rows.count - 1].count)
              rowMidYs[rowMidYs.count - 1] = (lastY * (cnt - 1.0) + p.midY) / cnt
              rowHeights[rowHeights.count - 1] = max(lastH, p.height)
              continue
            }
          }
          rows.append([p])
          rowMidYs.append(p.midY)
          rowHeights.append(p.height)
        }
        rowText = rows.map { r in
          r.sorted { $0.minX < $1.minX }.map { $0.text }.joined(separator: " ")
        }.joined(separator: "\n")
      }
    }

    pages.append([
      "page": i + 1,
      "anchor": "\(i + 1)쪽",
      "width": (bounds.width * 100).rounded() / 100,
      "height": (bounds.height * 100).rounded() / 100,
      "text": text,
      "row_text": rowText
    ])
  }

  printJSON([
    "ok": true,
    "path": pdfPath,
    "engine": "macOS PDFKit",
    "page_count": doc.pageCount,
    "pages": pages
  ])
  return 0
}

// MARK: - 3. Out-of-Browser Native NSAlert Seal
func runSeal(_ args: [String]) -> Int32 {
  var cardPath = ""
  var headlessApprove = false
  var headlessDeny = false

  var i = 0
  while i < args.count {
    switch args[i] {
    case "--card-json":
      if i + 1 < args.count {
        cardPath = args[i + 1]
        i += 1
      }
    case "--headless-test-approve":
      headlessApprove = true
    case "--headless-test-deny":
      headlessDeny = true
    default:
      break
    }
    i += 1
  }

  guard !cardPath.isEmpty,
        let raw = try? Data(contentsOf: URL(fileURLWithPath: cardPath)),
        let card = try? JSONSerialization.jsonObject(with: raw) as? [String: Any] else {
    printJSON(["ok": false, "error": "invalid_card_json"])
    return 1
  }

  let digest = card["digest"] as? String ?? ""
  let effectId = card["effect_id"] as? String ?? ""
  let title = card["title"] as? String ?? "Kordel 외부 실행 결재"
  let faceLines = card["face"] as? [String] ?? []
  let warnings = card["warnings"] as? [String] ?? []

  if headlessApprove || headlessDeny {
    if ProcessInfo.processInfo.environment["SALLIM_ALLOW_TEST_SEAL"] != "1" {
      printJSON([
        "ok": false,
        "approved": false,
        "error": "headless_test_seal_forbidden_in_production"
      ])
      return 2
    }
    let nonce = UUID().uuidString
    let approved = headlessApprove && !headlessDeny
    let token = approved ? sha256Hex("SALLIM-NATIVE-SEAL-V1|\(effectId)|\(digest)|\(nonce)") : ""
    printJSON([
      "ok": true,
      "approved": approved,
      "mode": "headless_test",
      "effect_id": effectId,
      "digest": digest,
      "nonce": nonce,
      "seal_token": token,
      "timestamp": Int(Date().timeIntervalSince1970)
    ])
    return 0
  }

  // Real physical macOS NSAlert outside browser DOM
  let app = NSApplication.shared
  app.setActivationPolicy(.accessory)
  app.activate(ignoringOtherApps: true)

  let alert = NSAlert()
  alert.messageText = "Kordel Seal · 본체 도장 결재 — \(title)"
  var lines: [String] = []
  lines.append("[실행 명세]")
  lines.append(contentsOf: faceLines)
  if !warnings.isEmpty {
    lines.append("")
    lines.append("[주의 · 확인 사항]")
    for w in warnings {
      lines.append("• \(w)")
    }
  }
  lines.append("")
  lines.append("명세 지문(SHA-256): \(digest.prefix(16))…")
  lines.append("※ 브라우저 밖 macOS 네이티브 도장 창입니다. 눈으로 확인한 뒤 도장을 찍으세요.")

  alert.informativeText = lines.joined(separator: "\n")
  alert.alertStyle = warnings.isEmpty ? .informational : .warning
  alert.addButton(withTitle: "도장 찍기 (승인)")
  alert.addButton(withTitle: "취소 (거절)")

  let resp = alert.runModal()
  let approved = (resp == .alertFirstButtonReturn)
  let nonce = UUID().uuidString
  let token = approved ? sha256Hex("SALLIM-NATIVE-SEAL-V1|\(effectId)|\(digest)|\(nonce)") : ""

  printJSON([
    "ok": true,
    "approved": approved,
    "mode": "native_nsalert",
    "effect_id": effectId,
    "digest": digest,
    "nonce": nonce,
    "seal_token": token,
    "timestamp": Int(Date().timeIntervalSince1970)
  ])
  return 0
}

// MARK: - 4. On-Device Korean TTS (AVSpeechSynthesizer)
final class TTSRunner: NSObject, @unchecked Sendable {
  let synth = AVSpeechSynthesizer()

  func synthesize(_ text: String, outPath: String?, playAudio: Bool) async -> [String: Any] {
    let voice = AVSpeechSynthesisVoice(language: "ko-KR")
    let utterance = AVSpeechUtterance(string: text)
    utterance.voice = voice
    utterance.rate = AVSpeechUtteranceDefaultSpeechRate

    if playAudio && outPath == nil {
      let t0 = Date()
      synth.speak(utterance)
      while synth.isSpeaking {
        try? await Task.sleep(for: .milliseconds(50))
      }
      return [
        "ok": true,
        "engine": "macOS AVSpeechSynthesizer (on-device)",
        "voice": voice?.name ?? "ko-KR",
        "text": text,
        "played": true,
        "all_ms": Int(Date().timeIntervalSince(t0) * 1000)
      ]
    }

    return await withCheckedContinuation { cont in
      let t0 = Date()
      var firstMs = 0
      var totalFrames: Double = 0
      var sampleRate: Double = 22050
      var audioFile: AVAudioFile? = nil
      var done = false
      var writeErr: String? = nil

      synth.write(utterance) { buf in
        guard let pcm = buf as? AVAudioPCMBuffer else { return }
        if pcm.frameLength == 0 {
          if !done {
            done = true
            audioFile = nil
            var res: [String: Any] = [
              "ok": writeErr == nil,
              "engine": "macOS AVSpeechSynthesizer (on-device)",
              "voice": voice?.name ?? "ko-KR",
              "text": text,
              "first_ms": firstMs,
              "all_ms": Int(Date().timeIntervalSince(t0) * 1000),
              "audio_ms": Int((totalFrames / max(sampleRate, 1)) * 1000)
            ]
            if let outPath { res["out_path"] = outPath }
            if let writeErr { res["error"] = writeErr }
            cont.resume(returning: res)
          }
          return
        }
        if firstMs == 0 {
          firstMs = Int(Date().timeIntervalSince(t0) * 1000)
        }
        sampleRate = pcm.format.sampleRate
        totalFrames += Double(pcm.frameLength)
        if let outPath {
          do {
            if audioFile == nil {
              let url = URL(fileURLWithPath: outPath)
              audioFile = try AVAudioFile(
                forWriting: url,
                settings: pcm.format.settings,
                commonFormat: pcm.format.commonFormat,
                interleaved: pcm.format.isInterleaved
              )
            }
            try audioFile?.write(from: pcm)
          } catch {
            writeErr = "\(error)"
          }
        }
      }
    }
  }
}

func runTTS(_ args: [String]) async -> Int32 {
  var textParts: [String] = []
  var outPath: String? = nil
  var playAudio = false
  var i = 0
  while i < args.count {
    if args[i] == "--out", i + 1 < args.count {
      outPath = args[i + 1]
      i += 1
    } else if args[i] == "--play" {
      playAudio = true
    } else {
      textParts.append(args[i])
    }
    i += 1
  }
  let text = textParts.joined(separator: " ")
  if text.isEmpty {
    printJSON(["ok": false, "error": "empty_text"])
    return 1
  }
  let runner = TTSRunner()
  let res = await runner.synthesize(text, outPath: outPath, playAudio: playAudio)
  printJSON(res)
  return (res["ok"] as? Bool == true) ? 0 : 1
}

// MARK: - 5. On-Device Korean STT (SpeechAnalyzer / SFSpeechRecognizer + AVAudioEngine)
func runSTT(_ args: [String]) async -> Int32 {
  let authName: (SFSpeechRecognizerAuthorizationStatus) -> String = { s in
    switch s {
    case .authorized: return "authorized"
    case .denied: return "denied"
    case .restricted: return "restricted"
    case .notDetermined: return "not_determined"
    @unknown default: return "unknown"
    }
  }
  let micName: (AVAuthorizationStatus) -> String = { s in
    switch s {
    case .authorized: return "authorized"
    case .denied: return "denied"
    case .restricted: return "restricted"
    case .notDetermined: return "not_determined"
    @unknown default: return "unknown"
    }
  }

  if args.isEmpty || args[0] == "--mic" {
    let speechAuth = SFSpeechRecognizer.authorizationStatus()
    let micAuth = AVCaptureDevice.authorizationStatus(for: .audio)
    var recordSeconds: Double? = nil
    var idx = 1
    while idx < args.count {
      if args[idx] == "--seconds", idx + 1 < args.count, let sec = Double(args[idx + 1]) {
        recordSeconds = min(max(sec, 0.5), 30.0)
        idx += 1
      }
      idx += 1
    }

    // If caller requested live mic recording (--seconds N)
    if let seconds = recordSeconds {
      if micAuth != .authorized || speechAuth != .authorized {
        printJSON([
          "ok": false,
          "mode": "mic_permission_required",
          "locale": "ko-KR",
          "on_device_supported": true,
          "speech_auth": authName(speechAuth),
          "mic_auth": micName(micAuth),
          "error": "mic_or_speech_permission_required",
          "guidance": "마이크 또는 음성 인식 권한이 아직 허용되지 않았습니다. Kordel.app으로 실행하거나 시스템 설정 > 개인정보 보호 및 보안 > 마이크·음성 인식 권한을 허용해 주세요."
        ])
        return 0
      }

      // Authorized: record short clip via AVAudioEngine and transcribe on-device
      let t0 = Date()
      let tmpURL = FileManager.default.temporaryDirectory
        .appendingPathComponent("sallim-mic-\(UUID().uuidString).caf")
      defer { try? FileManager.default.removeItem(at: tmpURL) }
      do {
        let engine = AVAudioEngine()
        let input = engine.inputNode
        let format = input.outputFormat(forBus: 0)
        let outFile = try AVAudioFile(
          forWriting: tmpURL,
          settings: format.settings,
          commonFormat: format.commonFormat,
          interleaved: format.isInterleaved
        )
        input.installTap(onBus: 0, bufferSize: 1024, format: format) { buffer, _ in
          try? outFile.write(from: buffer)
        }
        engine.prepare()
        try engine.start()
        try await Task.sleep(for: .milliseconds(Int(seconds * 1000)))
        engine.stop()
        input.removeTap(onBus: 0)

        let ko = Locale(identifier: "ko_KR")
        let transcriber = SpeechTranscriber(
          locale: ko,
          transcriptionOptions: [],
          reportingOptions: [],
          attributeOptions: []
        )
        let analyzer = SpeechAnalyzer(modules: [transcriber])
        let readFile = try AVAudioFile(forReading: tmpURL)
        async let collected: String = {
          var out = ""
          for try await r in transcriber.results {
            out += String(r.text.characters)
          }
          return out
        }()
        if let last = try await analyzer.analyzeSequence(from: readFile) {
          try await analyzer.finalizeAndFinish(through: last)
        } else {
          await analyzer.cancelAndFinishNow()
        }
        let text = try await collected
        printJSON([
          "ok": true,
          "mode": "mic_transcribe",
          "engine": "macOS AVAudioEngine + SpeechAnalyzer (on-device ko_KR)",
          "on_device": true,
          "seconds": seconds,
          "text": text,
          "elapsed_ms": Int(Date().timeIntervalSince(t0) * 1000)
        ])
        return 0
      } catch {
        printJSON([
          "ok": false,
          "mode": "mic_transcribe",
          "error": "\(error)",
          "elapsed_ms": Int(Date().timeIntervalSince(t0) * 1000)
        ])
        return 1
      }
    }

    // Fast status check without blocking (truthful on-device support check, no network fallback)
    let onDeviceAvail = SFSpeechRecognizer(locale: Locale(identifier: "ko-KR"))?.supportsOnDeviceRecognition ?? false
    printJSON([
      "ok": true,
      "mode": "mic_status",
      "locale": "ko-KR",
      "on_device_supported": onDeviceAvail,
      "speech_auth": authName(speechAuth),
      "mic_auth": micName(micAuth),
      "guidance": "온디바이스 한국어 음성 인식은 macOS Speech 프레임워크로 기기 안에서 처리됩니다. 마이크 실시간 입력은 Kordel.app 또는 시스템 설정 > 개인정보 보호 및 보안 > 마이크/음성 인식 권한이 필요하며, 오디오 파일은 `./kordel voice stt <파일.caf|wav>`로 바로 인식할 수 있습니다."
    ])
    return 0
  }

  let audioPath = args[0]
  let url = URL(fileURLWithPath: audioPath)
  guard FileManager.default.fileExists(atPath: audioPath) else {
    printJSON(["ok": false, "error": "audio_file_not_found", "path": audioPath])
    return 1
  }

  let t0 = Date()
  // Prefer macOS 26 on-device SpeechAnalyzer / SpeechTranscriber
  do {
    let ko = Locale(identifier: "ko_KR")
    let transcriber = SpeechTranscriber(
      locale: ko,
      transcriptionOptions: [],
      reportingOptions: [],
      attributeOptions: []
    )
    let analyzer = SpeechAnalyzer(modules: [transcriber])
    let file = try AVAudioFile(forReading: url)
    async let collected: String = {
      var out = ""
      for try await r in transcriber.results {
        out += String(r.text.characters)
      }
      return out
    }()
    if let last = try await analyzer.analyzeSequence(from: file) {
      try await analyzer.finalizeAndFinish(through: last)
    } else {
      await analyzer.cancelAndFinishNow()
    }
    let text = try await collected
    printJSON([
      "ok": true,
      "engine": "macOS SpeechAnalyzer (on-device ko_KR)",
      "on_device": true,
      "path": audioPath,
      "text": text,
      "elapsed_ms": Int(Date().timeIntervalSince(t0) * 1000)
    ])
    return 0
  } catch {
    printJSON([
      "ok": false,
      "engine": "macOS SpeechAnalyzer (on-device ko_KR)",
      "on_device": true,
      "path": audioPath,
      "error": "\(error)"
    ])
    return 1
  }
}

// MARK: - 6. Real Korean PDF & PNG Fixture Renderer (CoreText + CoreGraphics)
func drawKoreanText(_ ctx: CGContext, text: String, rect: CGRect, fontSize: CGFloat) {
  let font = CTFontCreateWithName("AppleSDGothicNeo-Regular" as CFString, fontSize, nil)
  let style = NSMutableParagraphStyle()
  style.lineSpacing = 8
  let attrs: [NSAttributedString.Key: Any] = [
    .font: font,
    .foregroundColor: NSColor.black,
    .paragraphStyle: style
  ]
  let attrStr = NSAttributedString(string: text, attributes: attrs)
  let framesetter = CTFramesetterCreateWithAttributedString(attrStr as CFAttributedString)
  let path = CGPath(rect: rect, transform: nil)
  let frame = CTFramesetterCreateFrame(framesetter, CFRange(location: 0, length: 0), path, nil)
  CTFrameDraw(frame, ctx)
}

func runRenderFixture(_ args: [String]) -> Int32 {
  var pdfOut = ""
  var pngOut = ""
  var jsonPath = ""
  var i = 0
  while i < args.count {
    switch args[i] {
    case "--pdf": if i + 1 < args.count { pdfOut = args[i + 1]; i += 1 }
    case "--png": if i + 1 < args.count { pngOut = args[i + 1]; i += 1 }
    case "--text-json": if i + 1 < args.count { jsonPath = args[i + 1]; i += 1 }
    default: break
    }
    i += 1
  }

  guard let raw = try? Data(contentsOf: URL(fileURLWithPath: jsonPath)),
        let spec = try? JSONSerialization.jsonObject(with: raw) as? [String: Any] else {
    printJSON(["ok": false, "error": "invalid_fixture_json"])
    return 1
  }

  if !pdfOut.isEmpty, let pdfPages = spec["pdf_pages"] as? [String] {
    var mediaBox = CGRect(x: 0, y: 0, width: 595, height: 842)
    guard let ctx = CGContext(URL(fileURLWithPath: pdfOut) as CFURL, mediaBox: &mediaBox, nil) else {
      printJSON(["ok": false, "error": "cannot_create_pdf"])
      return 1
    }
    for pageText in pdfPages {
      ctx.beginPDFPage(nil)
      ctx.setFillColor(CGColor(red: 1, green: 1, blue: 1, alpha: 1))
      ctx.fill(mediaBox)
      drawKoreanText(ctx, text: pageText, rect: CGRect(x: 48, y: 48, width: 499, height: 746), fontSize: 16)
      ctx.endPDFPage()
    }
    ctx.closePDF()
  }

  if !pngOut.isEmpty, let pngText = spec["png_text"] as? String {
    let width = 1400
    let height = 900
    let cs = CGColorSpaceCreateDeviceRGB()
    guard let ctx = CGContext(
      data: nil,
      width: width,
      height: height,
      bitsPerComponent: 8,
      bytesPerRow: width * 4,
      space: cs,
      bitmapInfo: CGImageAlphaInfo.premultipliedLast.rawValue
    ) else {
      printJSON(["ok": false, "error": "cannot_create_bitmap"])
      return 1
    }
    ctx.setFillColor(CGColor(red: 1, green: 1, blue: 1, alpha: 1))
    ctx.fill(CGRect(x: 0, y: 0, width: width, height: height))
    drawKoreanText(ctx, text: pngText, rect: CGRect(x: 60, y: 60, width: CGFloat(width - 120), height: CGFloat(height - 120)), fontSize: 38)
    guard let cgImg = ctx.makeImage(),
          let dest = CGImageDestinationCreateWithURL(URL(fileURLWithPath: pngOut) as CFURL, UTType.png.identifier as CFString, 1, nil) else {
      printJSON(["ok": false, "error": "cannot_save_png"])
      return 1
    }
    CGImageDestinationAddImage(dest, cgImg, nil)
    if !CGImageDestinationFinalize(dest) {
      printJSON(["ok": false, "error": "png_finalize_failed"])
      return 1
    }
  }

  printJSON(["ok": true, "pdf": pdfOut, "png": pngOut])
  return 0
}

// MARK: - 7. CoreImage QR Code SVG Generator (Y-axis flipped for SVG top-left origin)
func runQRSVG(_ args: [String]) -> Int32 {
  let text = args.joined(separator: " ")
  if text.isEmpty {
    printJSON(["ok": false, "error": "empty_qr_text"])
    return 1
  }
  guard let filter = CIFilter(name: "CIQRCodeGenerator") else {
    printJSON(["ok": false, "error": "qr_filter_unavailable"])
    return 1
  }
  filter.setValue(Data(text.utf8), forKey: "inputMessage")
  filter.setValue("M", forKey: "inputCorrectionLevel")
  guard let ciImage = filter.outputImage else {
    printJSON(["ok": false, "error": "qr_generation_failed"])
    return 1
  }

  let extent = ciImage.extent.integral
  let w = Int(extent.width)
  let h = Int(extent.height)
  guard w > 0 && h > 0 else {
    printJSON(["ok": false, "error": "invalid_qr_bounds"])
    return 1
  }

  let rowBytes = w * 4
  var bitmap = [UInt8](repeating: 255, count: rowBytes * h)
  let ciCtx = CIContext(options: [.useSoftwareRenderer: true])
  ciCtx.render(
    ciImage,
    toBitmap: &bitmap,
    rowBytes: rowBytes,
    bounds: extent,
    format: .RGBA8,
    colorSpace: CGColorSpaceCreateDeviceRGB()
  )

  let quiet = 4
  let totalW = w + quiet * 2
  let totalH = h + quiet * 2
  var pathParts: [String] = []
  pathParts.reserveCapacity(w * h / 2)

  // CIContext.render(toBitmap:) writes rows bottom-up or top-down depending on coordinate origin;
  // check pixel row order so finder patterns are guaranteed at Top-Left, Top-Right, and Bottom-Left.
  let rowTopHasRightFinder = (w >= 9) && (bitmap[1 * rowBytes + (w - 2) * 4] < 128) && (bitmap[1 * rowBytes + (w - 8) * 4] < 128)
  let flipY = !rowTopHasRightFinder

  for y in 0..<h {
    let sy = flipY ? (h - 1 - y) : y
    var x = 0
    while x < w {
      let offset = sy * rowBytes + x * 4
      if bitmap[offset] < 128 {
        var runEnd = x + 1
        while runEnd < w && bitmap[sy * rowBytes + runEnd * 4] < 128 {
          runEnd += 1
        }
        let runLen = runEnd - x
        pathParts.append("M\(x + quiet),\(y + quiet)h\(runLen)v1h-\(runLen)z")
        x = runEnd
      } else {
        x += 1
      }
    }
  }

  let svg = """
  <svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 \(totalW) \(totalH)" width="256" height="256" shape-rendering="crispEdges"><rect width="\(totalW)" height="\(totalH)" fill="#ffffff"/><path fill="#111111" d="\(pathParts.joined())"/></svg>
  """

  printJSON([
    "ok": true,
    "svg": svg,
    "modules": w,
    "width": totalW,
    "height": totalH
  ])
  return 0
}

// MARK: - 8. PDFKit Page-to-PNG Renderer (1-based page index)
func runPDFRender(_ args: [String]) -> Int32 {
  guard args.count >= 3 else {
    printJSON(["ok": false, "error": "usage: sallim_native pdf-render <pdf_path> <page_1based> <out_png_path> [--scale N]"])
    return 1
  }
  let pdfPath = args[0]
  guard let page1 = Int(args[1]), page1 >= 1 else {
    printJSON(["ok": false, "error": "invalid_page_number", "page": args[1]])
    return 1
  }
  let outPng = args[2]
  var scale: CGFloat = 2.0
  var idx = 3
  while idx < args.count {
    if args[idx] == "--scale", idx + 1 < args.count, let s = Double(args[idx + 1]) {
      scale = CGFloat(min(max(s, 0.5), 4.0))
      idx += 1
    }
    idx += 1
  }

  let pdfURL = URL(fileURLWithPath: pdfPath)
  guard let doc = PDFDocument(url: pdfURL) else {
    printJSON(["ok": false, "error": "cannot_load_pdf", "path": pdfPath])
    return 1
  }
  guard page1 <= doc.pageCount, let page = doc.page(at: page1 - 1) else {
    printJSON(["ok": false, "error": "page_out_of_range", "page": page1, "page_count": doc.pageCount])
    return 1
  }

  let bounds = page.bounds(for: .mediaBox)
  let width = max(1, Int((bounds.width * scale).rounded()))
  let height = max(1, Int((bounds.height * scale).rounded()))
  let cs = CGColorSpaceCreateDeviceRGB()
  guard let ctx = CGContext(
    data: nil,
    width: width,
    height: height,
    bitsPerComponent: 8,
    bytesPerRow: width * 4,
    space: cs,
    bitmapInfo: CGImageAlphaInfo.premultipliedLast.rawValue
  ) else {
    printJSON(["ok": false, "error": "cannot_create_bitmap"])
    return 1
  }

  ctx.setFillColor(CGColor(red: 1, green: 1, blue: 1, alpha: 1))
  ctx.fill(CGRect(x: 0, y: 0, width: width, height: height))
  ctx.saveGState()
  ctx.scaleBy(x: scale, y: scale)
  ctx.translateBy(x: -bounds.origin.x, y: -bounds.origin.y)
  page.draw(with: .mediaBox, to: ctx)
  ctx.restoreGState()

  let outURL = URL(fileURLWithPath: outPng)
  try? FileManager.default.createDirectory(at: outURL.deletingLastPathComponent(), withIntermediateDirectories: true)

  guard let cgImg = ctx.makeImage(),
        let dest = CGImageDestinationCreateWithURL(outURL as CFURL, UTType.png.identifier as CFString, 1, nil) else {
    printJSON(["ok": false, "error": "cannot_save_png", "path": outPng])
    return 1
  }
  CGImageDestinationAddImage(dest, cgImg, nil)
  if !CGImageDestinationFinalize(dest) {
    printJSON(["ok": false, "error": "png_finalize_failed", "path": outPng])
    return 1
  }

  printJSON([
    "ok": true,
    "path": outPng,
    "page": page1,
    "page_count": doc.pageCount,
    "width": width,
    "height": height
  ])
  return 0
}

// MARK: - 9. WKWebView Static HTML -> True Multi-Page A4 Print PDF Renderer
@MainActor
final class HTMLToPDFWorker: NSObject, WKNavigationDelegate {
  private var webView: WKWebView?
  private var window: NSWindow?
  private var continuation: CheckedContinuation<Result<Void, Error>, Never>?
  private var printContinuation: CheckedContinuation<Bool, Never>?
  private var finished = false

  @objc func printOpDidRun(_ op: NSPrintOperation, success: Bool, contextInfo: UnsafeMutableRawPointer?) {
    printContinuation?.resume(returning: success)
    printContinuation = nil
  }

  func render(htmlPath: String, outPdfPath: String) async -> [String: Any] {
    guard FileManager.default.fileExists(atPath: htmlPath),
          var htmlStr = try? String(contentsOfFile: htmlPath, encoding: .utf8) else {
      return ["ok": false, "error": "html_not_found", "path": htmlPath]
    }
    let outURL = URL(fileURLWithPath: outPdfPath)
    try? FileManager.default.createDirectory(at: outURL.deletingLastPathComponent(), withIntermediateDirectories: true)

    let app = NSApplication.shared
    app.setActivationPolicy(.prohibited)

    // True A4 page geometry (595.28 x 841.89 pt) with margins and repeating table headers
    let MT: CGFloat = 45.35
    let ML: CGFloat = 39.69
    let PW: CGFloat = 595.28
    let PH: CGFloat = 841.89
    let K: CGFloat = 0.8
    let cssW = (PW - 2 * ML) / K
    let cssH = (PH - 2 * MT) / K

    // Convert pt/mm in <style> to scaled px for crisp WebKit A4 print layout
    if let r = htmlStr.range(of: "<style>"), let e = htmlStr.range(of: "</style>") {
      var css = String(htmlStr[r.upperBound..<e.lowerBound])
      for (u, f) in [("pt", 1.0 / Double(K)), ("mm", 72.0 / 25.4 / Double(K))] {
        if let re = try? NSRegularExpression(pattern: "([0-9]*\\.?[0-9]+)" + u + "\\b") {
          let ns = css as NSString
          for m in re.matches(in: css, range: NSRange(location: 0, length: ns.length)).reversed() {
            if let val = Double(ns.substring(with: m.range(at: 1))) {
              css = (css as NSString).replacingCharacters(in: m.range, with: String(format: "%.3fpx", val * f))
            }
          }
        }
      }
      htmlStr.replaceSubrange(r.upperBound..<e.lowerBound, with: css)
    }

    let cfg = WKWebViewConfiguration()
    cfg.defaultWebpagePreferences.allowsContentJavaScript = false
    cfg.websiteDataStore = .nonPersistent()
    cfg.preferences.shouldPrintBackgrounds = true
    let pageRect = NSRect(x: 0, y: 0, width: cssW, height: cssH)
    let wv = WKWebView(frame: pageRect, configuration: cfg)
    wv.navigationDelegate = self
    let win = NSWindow(
      contentRect: pageRect,
      styleMask: [.borderless],
      backing: .buffered,
      defer: true
    )
    win.contentView = wv
    self.webView = wv
    self.window = win
    self.finished = false

    let navResult: Result<Void, Error> = await withCheckedContinuation { cont in
      self.continuation = cont
      wv.loadHTMLString(htmlStr, baseURL: nil)
    }

    switch navResult {
    case .failure(let err):
      return ["ok": false, "error": "load_failed: \(err)", "path": outPdfPath]
    case .success:
      break
    }

    try? await Task.sleep(for: .milliseconds(120))

    // Paginate into exact A4 sections with repeating <thead> headers and page footers
    let availH = Double(cssH) - 26.0
    let paginateJS = """
    (function(H){
      const B=document.body,R=e=>e.getBoundingClientRect();
      let prev=R(B).top,cur,y,pages=[];
      const mk=()=>{cur=document.createElement('section');B.appendChild(cur);pages.push(cur);y=0};
      const m=[...B.children].map(e=>{
        const r=R(e),lead=Math.max(0,r.top-prev);prev=r.bottom;
        if(e.tagName!=='TABLE')return{e,lead,h:r.height,head:/^H/.test(e.tagName)};
        const b=e.tBodies[0],q=R(b);
        return{e,t:1,lead,h:q.top-r.top,tail:r.bottom-q.bottom,rows:[...b.rows].map(x=>[x,R(x).height])};
      });
      mk();
      m.forEach((b,i)=>{
        const n=m[i+1];
        if(!b.t){
          const need=b.lead+b.h+(b.head&&n?n.lead+(n.t?n.h+n.rows.slice(0,2).reduce((s,r)=>s+r[1],0):Math.min(n.h,44)):0);
          if(y&&y+need>H)mk();
          cur.appendChild(b.e);y+=b.lead+b.h;
        } else {
          let k=0,lead=b.lead;
          while(k<b.rows.length){
            if(y&&y+lead+b.h+b.tail+b.rows[k][1]>H)mk();
            const t=b.e.cloneNode(false);
            [...b.e.children].forEach(c=>{if(c.tagName!=='TBODY')t.appendChild(c.cloneNode(true))});
            const tb=document.createElement('tbody');t.appendChild(tb);
            y+=lead+b.h+b.tail;lead=0;
            do{tb.appendChild(b.rows[k][0]);y+=b.rows[k][1];k++}while(k<b.rows.length&&y+b.rows[k][1]<=H);
            cur.appendChild(t);
            if(k<b.rows.length)mk();
          }
          b.e.remove();
        }
      });
      pages.forEach(p=>{p.style.cssText='position:relative;height:'+(H+20)+'px;overflow:hidden'});
      pages.forEach((p,i)=>{
        if(i<pages.length-1)p.style.breakAfter='page';
        const f=document.createElement('div');
        f.textContent=(i+1)+' / '+pages.length;
        f.style.cssText='position:absolute;bottom:0;left:0;right:0;text-align:center;font-size:10px;color:#666';
        p.appendChild(f);
      });
      return JSON.stringify({pages:pages.length});
    })(\(availH))
    """
    _ = try? await wv.evaluateJavaScript(paginateJS)
    try? await Task.sleep(for: .milliseconds(80))

    let printInfo = NSPrintInfo()
    printInfo.paperSize = NSSize(width: PW, height: PH)
    printInfo.topMargin = MT
    printInfo.bottomMargin = MT
    printInfo.leftMargin = ML
    printInfo.rightMargin = ML
    printInfo.horizontalPagination = .fit
    printInfo.verticalPagination = .automatic
    printInfo.isHorizontallyCentered = false
    printInfo.isVerticallyCentered = false
    printInfo.jobDisposition = .save
    printInfo.dictionary()[NSPrintInfo.AttributeKey.jobSavingURL] = outURL

    let printOp = wv.printOperation(with: printInfo)
    printOp.showsPrintPanel = false
    printOp.showsProgressPanel = false
    printOp.view?.frame = wv.bounds

    let ok: Bool = await withCheckedContinuation { cont in
      self.printContinuation = cont
      printOp.runModal(
        for: win,
        delegate: self,
        didRun: #selector(self.printOpDidRun(_:success:contextInfo:)),
        contextInfo: nil
      )
    }

    guard ok, FileManager.default.fileExists(atPath: outPdfPath),
          let pdfData = try? Data(contentsOf: outURL),
          let doc = PDFDocument(data: pdfData),
          doc.pageCount >= 1 else {
      return ["ok": false, "error": "pdf_print_operation_failed", "path": outPdfPath]
    }
    return [
      "ok": true,
      "path": outPdfPath,
      "pages": doc.pageCount,
      "size": pdfData.count,
      "engine": "macOS WKWebView A4 PrintOperation (static HTML)"
    ]
  }

  func webView(_ webView: WKWebView, didFinish navigation: WKNavigation!) {
    guard !finished else { return }
    finished = true
    continuation?.resume(returning: .success(()))
    continuation = nil
  }

  func webView(_ webView: WKWebView, didFail navigation: WKNavigation!, withError error: Error) {
    guard !finished else { return }
    finished = true
    continuation?.resume(returning: .failure(error))
    continuation = nil
  }

  func webView(_ webView: WKWebView, didFailProvisionalNavigation navigation: WKNavigation!, withError error: Error) {
    guard !finished else { return }
    finished = true
    continuation?.resume(returning: .failure(error))
    continuation = nil
  }
}

@MainActor
func runHTMLPDF(_ args: [String]) async -> Int32 {
  guard args.count >= 2 else {
    printJSON(["ok": false, "error": "usage: sallim_native html-pdf <html_path> <out_pdf_path>"])
    return 1
  }
  let worker = HTMLToPDFWorker()
  let res = await worker.render(htmlPath: args[0], outPdfPath: args[1])
  printJSON(res)
  return (res["ok"] as? Bool == true) ? 0 : 1
}

// MARK: - 10. Non-Persistent WKWebView Interactive Browser Runner (browse-run)
@MainActor
final class BrowserRunner: NSObject, WKNavigationDelegate, WKUIDelegate {
  private var webView: WKWebView?
  private var window: NSWindow?
  private var navCont: CheckedContinuation<Result<Void, Error>, Never>?
  private var navDone = true
  private var allowedLocalOrigin: String = ""
  private var isNavigating = false
  private var interceptedSubmit = false
  private var interceptedSubmitReason: String = ""
  private var interceptedSubmitURL: String = ""

  private func isPrivateOrLocalHost(_ host: String) -> Bool {
    let h = host.lowercased()
    if h.isEmpty || h == "localhost" || h.hasSuffix(".local") || h.hasSuffix(".internal") {
      return true
    }
    if h == "::1" || h == "[::1]" || h.hasPrefix("fe80:") || h.hasPrefix("fc") || h.hasPrefix("fd") {
      return true
    }
    let parts = h.split(separator: ".").compactMap { Int($0) }
    if parts.count == 4 && parts.allSatisfy({ $0 >= 0 && $0 <= 255 }) {
      let a = parts[0], b = parts[1]
      if a == 0 || a == 10 || a == 127 { return true }
      if a == 169 && b == 254 { return true }
      if a == 172 && (16...31).contains(b) { return true }
      if a == 192 && b == 168 { return true }
      if a == 100 && (64...127).contains(b) { return true }
      if a >= 224 { return true }
    }
    return false
  }

  private func isAllowedURL(_ url: URL) -> Bool {
    let abs = url.absoluteString.lowercased()
    if abs == "about:blank" { return true }
    guard let scheme = url.scheme?.lowercased() else { return false }
    let host = (url.host ?? "").lowercased()
    if !allowedLocalOrigin.isEmpty {
      let port = url.port ?? (scheme == "https" ? 443 : 80)
      let origin = "\(scheme)://\(host):\(port)"
      if origin == allowedLocalOrigin.lowercased() {
        return true
      }
    }
    if scheme != "https" { return false }
    if url.user != nil || url.password != nil { return false }
    if isPrivateOrLocalHost(host) { return false }
    return true
  }

  func webView(
    _ webView: WKWebView,
    decidePolicyFor navigationAction: WKNavigationAction,
    decisionHandler: @escaping (WKNavigationActionPolicy) -> Void
  ) {
    let method = (navigationAction.request.httpMethod ?? "GET").uppercased()
    if method != "GET" && method != "HEAD" {
      self.interceptedSubmit = true
      self.interceptedSubmitReason = "blocked_http_\(method)"
      self.interceptedSubmitURL = navigationAction.request.url?.absoluteString ?? ""
      decisionHandler(.cancel)
      return
    }
    if let url = navigationAction.request.url, isAllowedURL(url) {
      decisionHandler(.allow)
    } else {
      decisionHandler(.cancel)
    }
  }

  func webView(
    _ webView: WKWebView,
    createWebViewWith configuration: WKWebViewConfiguration,
    for navigationAction: WKNavigationAction,
    windowFeatures: WKWindowFeatures
  ) -> WKWebView? {
    if navigationAction.targetFrame == nil, let url = navigationAction.request.url, isAllowedURL(url) {
      webView.load(navigationAction.request)
    }
    return nil
  }

  func webView(_ webView: WKWebView, didStartProvisionalNavigation navigation: WKNavigation!) {
    isNavigating = true
  }

  func webView(_ webView: WKWebView, didFinish navigation: WKNavigation!) {
    isNavigating = false
    if !navDone {
      navDone = true
      navCont?.resume(returning: .success(()))
      navCont = nil
    }
  }

  func webView(_ webView: WKWebView, didFail navigation: WKNavigation!, withError error: Error) {
    isNavigating = false
    let nsErr = error as NSError
    if nsErr.domain == NSURLErrorDomain && nsErr.code == NSURLErrorCancelled { return }
    if !navDone {
      navDone = true
      navCont?.resume(returning: .failure(error))
      navCont = nil
    }
  }

  func webView(_ webView: WKWebView, didFailProvisionalNavigation navigation: WKNavigation!, withError error: Error) {
    isNavigating = false
    let nsErr = error as NSError
    if nsErr.domain == NSURLErrorDomain && nsErr.code == NSURLErrorCancelled { return }
    if !navDone {
      navDone = true
      navCont?.resume(returning: .failure(error))
      navCont = nil
    }
  }

  private func navigate(to url: URL, timeoutMs: Int) async -> Result<Void, Error> {
    guard let wv = self.webView else {
      return .failure(NSError(domain: "SallimBrowse", code: 1, userInfo: [NSLocalizedDescriptionKey: "webview_unavailable"]))
    }
    guard isAllowedURL(url) else {
      return .failure(NSError(domain: "SallimBrowse", code: 2, userInfo: [NSLocalizedDescriptionKey: "url_blocked_by_ssrf_policy"]))
    }
    self.navDone = false
    let res: Result<Void, Error> = await withCheckedContinuation { cont in
      self.navCont = cont
      let req = URLRequest(url: url, cachePolicy: .reloadIgnoringLocalAndRemoteCacheData, timeoutInterval: Double(max(timeoutMs, 2000)) / 1000.0)
      wv.load(req)
      Task { @MainActor in
        try? await Task.sleep(for: .milliseconds(max(timeoutMs, 2000)))
        if !self.navDone {
          self.navDone = true
          wv.stopLoading()
          self.navCont?.resume(returning: .failure(NSError(domain: "SallimBrowse", code: 3, userInfo: [NSLocalizedDescriptionKey: "navigation_timeout"])))
          self.navCont = nil
        }
      }
    }
    return res
  }

  private func evalJSON(_ js: String) async -> [String: Any] {
    guard let wv = self.webView else { return ["ok": false, "error": "webview_unavailable"] }
    do {
      let raw = try await wv.evaluateJavaScript(js)
      if let str = raw as? String,
         let data = str.data(using: .utf8),
         let obj = try? JSONSerialization.jsonObject(with: data) as? [String: Any] {
        return obj
      }
      if let dict = raw as? [String: Any] {
        return dict
      }
      return ["ok": true, "value": raw ?? ""]
    } catch {
      return ["ok": false, "error": "js_error: \(error)"]
    }
  }

  private func capturePNG(to outPath: String) async -> [String: Any]? {
    guard let wv = self.webView else { return nil }
    let outURL = URL(fileURLWithPath: outPath)
    try? FileManager.default.createDirectory(at: outURL.deletingLastPathComponent(), withIntermediateDirectories: true)
    let snapCfg = WKSnapshotConfiguration()
    snapCfg.rect = wv.bounds
    do {
      let nsImg = try await wv.takeSnapshot(configuration: snapCfg)
      guard let tiff = nsImg.tiffRepresentation,
            let rep = NSBitmapImageRep(data: tiff),
            let pngData = rep.representation(using: .png, properties: [:]) else {
        return nil
      }
      try pngData.write(to: outURL, options: .atomic)
      return [
        "path": outPath,
        "sha256": sha256HexData(pngData),
        "bytes": pngData.count,
        "width": rep.pixelsWide,
        "height": rep.pixelsHigh
      ]
    } catch {
      return nil
    }
  }

  private static let submitGuardUserScript = #"""
  (() => {
    if (window.__sallimSubmitGuardInstalled) return;
    window.__sallimSubmitGuardInstalled = true;
    window.__sallimInterceptedSubmit = null;

    function recordBlock(kind, method, url, summary) {
      if (!window.__sallimInterceptedSubmit) {
        window.__sallimInterceptedSubmit = {
          kind: String(kind || "submit"),
          method: String(method || "POST").toUpperCase(),
          url: String(url || location.href || ""),
          summary: String(summary || kind || "state_changing_request")
        };
      }
    }

    // 1) Block non-GET form submit events in capture phase before browser dispatches request
    document.addEventListener("submit", function(ev) {
      const form = ev.target;
      const m = ((form && (form.getAttribute("method") || form.method)) || "GET").toUpperCase();
      if (m !== "GET" && m !== "HEAD") {
        ev.preventDefault();
        ev.stopImmediatePropagation();
        recordBlock("form_submit", m, (form && form.action) || location.href, "form:" + m);
      }
    }, true);

    // 2) Override HTMLFormElement.prototype.submit and requestSubmit
    const origSubmit = HTMLFormElement.prototype.submit;
    HTMLFormElement.prototype.submit = function() {
      const m = ((this.getAttribute("method") || this.method) || "GET").toUpperCase();
      if (m !== "GET" && m !== "HEAD") {
        recordBlock("form_proto_submit", m, this.action || location.href, "form.submit:" + m);
        return;
      }
      return origSubmit.apply(this, arguments);
    };
    if (HTMLFormElement.prototype.requestSubmit) {
      const origReqSubmit = HTMLFormElement.prototype.requestSubmit;
      HTMLFormElement.prototype.requestSubmit = function(submitter) {
        const m = ((submitter && submitter.getAttribute && submitter.getAttribute("formmethod")) || this.getAttribute("method") || this.method || "GET").toUpperCase();
        if (m !== "GET" && m !== "HEAD") {
          recordBlock("form_request_submit", m, this.action || location.href, "form.requestSubmit:" + m);
          return;
        }
        return origReqSubmit.apply(this, arguments);
      };
    }

    // 3) Override fetch for non-GET/HEAD requests
    if (window.fetch) {
      const origFetch = window.fetch.bind(window);
      window.fetch = function(input, init) {
        let m = "GET";
        let url = "";
        if (typeof input === "string") { url = input; }
        else if (input && typeof input === "object") {
          url = input.url || "";
          if (input.method) m = String(input.method);
        }
        if (init && init.method) m = String(init.method);
        m = m.toUpperCase();
        if (m !== "GET" && m !== "HEAD") {
          recordBlock("fetch", m, url, "fetch:" + m + " " + url);
          return Promise.reject(new Error("SALLIM_SUBMIT_BLOCKED"));
        }
        return origFetch(input, init);
      };
    }

    // 4) Override XMLHttpRequest for non-GET/HEAD requests
    if (window.XMLHttpRequest) {
      const origOpen = XMLHttpRequest.prototype.open;
      const origSend = XMLHttpRequest.prototype.send;
      XMLHttpRequest.prototype.open = function(method, url) {
        this.__sallimMethod = String(method || "GET").toUpperCase();
        this.__sallimUrl = String(url || "");
        return origOpen.apply(this, arguments);
      };
      XMLHttpRequest.prototype.send = function() {
        const m = (this.__sallimMethod || "GET").toUpperCase();
        if (m !== "GET" && m !== "HEAD") {
          recordBlock("xhr", m, this.__sallimUrl || "", "xhr:" + m + " " + (this.__sallimUrl || ""));
          return;
        }
        return origSend.apply(this, arguments);
      };
    }

    // 5) Block navigator.sendBeacon (always POST)
    if (navigator && navigator.sendBeacon) {
      navigator.sendBeacon = function(url) {
        recordBlock("beacon", "POST", url, "sendBeacon:" + url);
        return false;
      };
    }
  })();
  """#

  private static let captchaDetectJS = #"""
  (() => {
    const url = (location.href || "").toLowerCase();
    const title = (document.title || "").toLowerCase();
    const bodyText = ((document.body && document.body.innerText) || "").slice(0, 10000).toLowerCase();
    const selectors = [
      'iframe[src*="challenges.cloudflare.com"]',
      'iframe[src*="turnstile"]',
      '.cf-turnstile',
      '[class*="cf-turnstile"]',
      '[id*="cf-turnstile"]',
      '#challenge-running',
      '#challenge-form',
      '#cf-challenge-running',
      'form[action*="/cdn-cgi/challenge"]',
      'iframe[src*="recaptcha"]',
      '.g-recaptcha',
      '#g-recaptcha',
      'iframe[src*="hcaptcha"]',
      '.h-captcha',
      'altcha-widget',
      '[data-altcha]',
      '[data-sitekey]',
      '[id*="captcha" i]',
      '[class*="captcha" i]'
    ];
    for (const sel of selectors) {
      try {
        const el = document.querySelector(sel);
        if (el) {
          return JSON.stringify({ detected: true, signal: "dom:" + sel, title: document.title || "", url: location.href || "" });
        }
      } catch (_) {}
    }
    const patterns = [
      "verify you are human",
      "사람인지 확인",
      "로봇이 아닙니다",
      "i'm not a robot",
      "i am not a robot",
      "cloudflare turnstile",
      "attention required! | cloudflare",
      "checking your browser",
      "자동입력 방지",
      "보안문자 입력",
      "captcha"
    ];
    for (const pat of patterns) {
      if (title.includes(pat) || bodyText.includes(pat) || url.includes(pat)) {
        return JSON.stringify({ detected: true, signal: "text:" + pat, title: document.title || "", url: location.href || "" });
      }
    }
    return JSON.stringify({ detected: false, signal: "", title: document.title || "", url: location.href || "" });
  })()
  """#

  private static let elementHelperJS = #"""
  (() => {
    function isVis(el) {
      if (!el || el.nodeType !== 1) return false;
      const st = window.getComputedStyle(el);
      if (!st || st.display === "none" || st.visibility === "hidden" || parseFloat(st.opacity) === 0) return false;
      const r = el.getBoundingClientRect();
      return (r.width > 0 || r.height > 0);
    }
    function uniqueSel(el) {
      if (el.id) return "#" + CSS.escape(el.id);
      const name = el.getAttribute("name");
      if (name) {
        const s = el.tagName.toLowerCase() + '[name="' + name.replace(/"/g, '\\"') + '"]';
        if (document.querySelectorAll(s).length === 1) return s;
      }
      const parts = [];
      let cur = el;
      while (cur && cur.nodeType === 1 && cur !== document.body && parts.length < 5) {
        let seg = cur.tagName.toLowerCase();
        if (cur.id) { parts.unshift("#" + CSS.escape(cur.id)); break; }
        let idx = 1;
        let sib = cur.previousElementSibling;
        while (sib) { if (sib.tagName === cur.tagName) idx++; sib = sib.previousElementSibling; }
        seg += ":nth-of-type(" + idx + ")";
        parts.unshift(seg);
        cur = cur.parentElement;
      }
      return parts.join(" > ");
    }
    window.__sallimBuildMap = function() {
      const nodes = Array.from(document.querySelectorAll(
        'a[href], button, input:not([type="hidden"]), textarea, select, [role="button"], [role="tab"], [role="link"]'
      ));
      const refs = {};
      const items = [];
      let count = 0;
      for (const el of nodes) {
        if (!isVis(el)) continue;
        count++;
        if (count > 40) break;
        const ref = "@e" + count;
        refs[ref] = el;
        items.push({
          ref,
          tag: el.tagName.toLowerCase(),
          type: (el.getAttribute("type") || el.getAttribute("role") || "").toLowerCase(),
          text: ((el.innerText || el.value || "").replace(/\s+/g, " ").trim()).slice(0, 80),
          placeholder: (el.getAttribute("placeholder") || "").slice(0, 80),
          aria_label: (el.getAttribute("aria-label") || "").slice(0, 80),
          name: (el.getAttribute("name") || "").slice(0, 60),
          selector: uniqueSel(el)
        });
      }
      window.__sallimRefs = refs;
      return items;
    };
    window.__sallimResolve = function(sel) {
      if (!sel) return null;
      if (!window.__sallimRefs) window.__sallimBuildMap();
      if (sel.startsWith("@e") && window.__sallimRefs && window.__sallimRefs[sel]) {
        return window.__sallimRefs[sel];
      }
      try {
        const direct = document.querySelector(sel);
        if (direct) return direct;
      } catch (_) {}
      const q = sel.trim().toLowerCase();
      const candidates = Array.from(document.querySelectorAll(
        'input:not([type="hidden"]), textarea, select, button, a[href], [role="button"], [role="tab"], [role="link"]'
      ));
      // 1) Exact match on placeholder / aria-label / name / text
      for (const el of candidates) {
        if (!isVis(el)) continue;
        const ph = (el.getAttribute("placeholder") || "").trim().toLowerCase();
        const al = (el.getAttribute("aria-label") || "").trim().toLowerCase();
        const nm = (el.getAttribute("name") || "").trim().toLowerCase();
        const tx = ((el.innerText || el.value || "").replace(/\s+/g, " ").trim()).toLowerCase();
        if (ph === q || al === q || nm === q || tx === q) return el;
      }
      // 2) Substring match
      for (const el of candidates) {
        if (!isVis(el)) continue;
        const ph = (el.getAttribute("placeholder") || "").trim().toLowerCase();
        const al = (el.getAttribute("aria-label") || "").trim().toLowerCase();
        const tx = ((el.innerText || el.value || "").replace(/\s+/g, " ").trim()).toLowerCase();
        if ((ph && ph.includes(q)) || (al && al.includes(q)) || (tx && tx.includes(q))) return el;
      }
      // 3) Label text -> for / nested input
      for (const lbl of Array.from(document.querySelectorAll("label"))) {
        const ltx = (lbl.innerText || "").trim().toLowerCase();
        if (ltx && ltx.includes(q)) {
          const forId = lbl.getAttribute("for");
          if (forId) {
            const target = document.getElementById(forId);
            if (target) return target;
          }
          const nested = lbl.querySelector("input, textarea, select");
          if (nested) return nested;
        }
      }
      return null;
    };
    return JSON.stringify({ ok: true });
  })()
  """#

  private static let snapshotJS = #"""
  (() => {
    const elements = window.__sallimBuildMap ? window.__sallimBuildMap() : [];
    const tables = [];
    for (const tbl of Array.from(document.querySelectorAll("table"))) {
      const st = window.getComputedStyle(tbl);
      if (!st || st.display === "none" || st.visibility === "hidden") continue;
      const rows = [];
      for (const tr of Array.from(tbl.querySelectorAll("tr"))) {
        const trSt = window.getComputedStyle(tr);
        if (!trSt || trSt.display === "none" || trSt.visibility === "hidden") continue;
        const cells = Array.from(tr.querySelectorAll("th, td")).map(c => (c.innerText || "").replace(/\s+/g, " ").trim());
        if (cells.length > 0 && cells.some(x => x.length > 0)) {
          rows.push(cells);
        }
      }
      if (rows.length > 0) tables.push(rows);
      if (tables.length >= 10) break;
    }
    const formValues = [];
    for (const f of Array.from(document.querySelectorAll('input:not([type="hidden"]), textarea, select'))) {
      const val = (f.value || "").trim();
      if (val) {
        formValues.push({
          name: f.getAttribute("name") || f.id || f.getAttribute("placeholder") || f.tagName.toLowerCase(),
          value: val.slice(0, 200)
        });
      }
    }
    const rawText = (document.body && document.body.innerText) ? document.body.innerText : "";
    const visibleText = rawText.replace(/\r\n/g, "\n").replace(/\n{3,}/g, "\n\n").trim().slice(0, 12000);
    return JSON.stringify({
      ok: true,
      final_url: location.href || "",
      title: document.title || "",
      visible_text: visibleText,
      tables: tables,
      elements: elements,
      form_values: formValues
    });
  })()
  """#

  private func checkCaptcha() async -> [String: Any] {
    return await evalJSON(Self.captchaDetectJS)
  }

  private func checkJSInterceptedSubmit() async -> [String: Any]? {
    let r = await evalJSON("(() => JSON.stringify(window.__sallimInterceptedSubmit || null))()")
    if let kind = r["kind"] as? String, !kind.isEmpty {
      return r
    }
    return nil
  }

  private func buildCaptchaPause(
    _ cap: [String: Any],
    defaultShotPath: String,
    screenshots: inout [[String: Any]],
    executedSteps: Int,
    fallbackUrl: String = ""
  ) async -> [String: Any] {
    var shotInfo: [String: Any]? = nil
    if !defaultShotPath.isEmpty {
      shotInfo = await capturePNG(to: defaultShotPath)
      if let s = shotInfo { screenshots.append(s) }
    }
    return [
      "ok": false,
      "paused": "CAPTCHA_HUMAN_REQUIRED",
      "signal": cap["signal"] as? String ?? "captcha",
      "title": cap["title"] as? String ?? "",
      "final_url": cap["url"] as? String ?? fallbackUrl,
      "url": cap["url"] as? String ?? fallbackUrl,
      "screenshot": shotInfo?["path"] as? String ?? "",
      "screenshots": screenshots,
      "steps_executed": executedSteps
    ]
  }

  private func buildInterceptedSubmitPause(
    selector: String,
    summary: String,
    defaultShotPath: String,
    screenshots: inout [[String: Any]],
    executedSteps: Int
  ) async -> [String: Any] {
    if !defaultShotPath.isEmpty, let s = await capturePNG(to: defaultShotPath) {
      screenshots.append(s)
    }
    var snap = await extractSnapshot()
    snap["ok"] = false
    snap["paused"] = "SUBMIT_REQUIRES_SEAL"
    snap["intercepted_submit"] = true
    snap["submit_selector"] = selector
    snap["submit_summary"] = summary
    snap["screenshots"] = screenshots
    snap["steps_executed"] = executedSteps
    return snap
  }

  private func extractSnapshot() async -> [String: Any] {
    _ = await evalJSON(Self.elementHelperJS)
    return await evalJSON(Self.snapshotJS)
  }

  func run(specPath: String) async -> [String: Any] {
    guard let raw = try? Data(contentsOf: URL(fileURLWithPath: specPath)),
          let spec = try? JSONSerialization.jsonObject(with: raw) as? [String: Any] else {
      return ["ok": false, "error": "invalid_browse_spec_json"]
    }

    let timeoutMs = min(max(spec["timeout_ms"] as? Int ?? 30000, 3000), 120000)
    let width = CGFloat(min(max(spec["viewport_width"] as? Int ?? 1280, 360), 1920))
    let height = CGFloat(min(max(spec["viewport_height"] as? Int ?? 900, 480), 1440))
    let defaultShotPath = spec["default_screenshot_path"] as? String ?? ""
    self.allowedLocalOrigin = spec["allowed_local_origin"] as? String ?? ""
    self.interceptedSubmit = false
    self.interceptedSubmitReason = ""
    self.interceptedSubmitURL = ""
    let steps = spec["steps"] as? [[String: Any]] ?? []

    let app = NSApplication.shared
    app.setActivationPolicy(.prohibited)

    // Non-persistent data store: 0 cookies, 0 sessions, 0 cache per run!
    let cfg = WKWebViewConfiguration()
    cfg.websiteDataStore = .nonPersistent()
    cfg.defaultWebpagePreferences.allowsContentJavaScript = true
    cfg.preferences.javaScriptCanOpenWindowsAutomatically = false
    let guardScript = WKUserScript(
      source: Self.submitGuardUserScript,
      injectionTime: .atDocumentStart,
      forMainFrameOnly: false
    )
    cfg.userContentController.addUserScript(guardScript)

    let rect = NSRect(x: 0, y: 0, width: width, height: height)
    let wv = WKWebView(frame: rect, configuration: cfg)
    wv.navigationDelegate = self
    wv.uiDelegate = self
    let win = NSWindow(contentRect: rect, styleMask: [.borderless], backing: .buffered, defer: false)
    win.contentView = wv
    self.webView = wv
    self.window = win

    let deadline = Date().addingTimeInterval(Double(timeoutMs) / 1000.0)
    var screenshots: [[String: Any]] = []
    var executedSteps = 0

    for step in steps {
      if Date() > deadline {
        var snap = await extractSnapshot()
        snap["ok"] = false
        snap["error"] = "browse_timeout"
        snap["screenshots"] = screenshots
        snap["steps_executed"] = executedSteps
        return snap
      }
      guard let op = (step["op"] as? String)?.lowercased() else { continue }

      if op == "goto" {
        guard let urlStr = step["url"] as? String, let url = URL(string: urlStr) else {
          return ["ok": false, "error": "invalid_url", "steps_executed": executedSteps]
        }
        let remMs = max(2000, Int(deadline.timeIntervalSinceNow * 1000))
        let navRes = await navigate(to: url, timeoutMs: min(remMs, 20000))
        switch navRes {
        case .failure(let err):
          return ["ok": false, "error": "navigation_failed: \(err.localizedDescription)", "steps_executed": executedSteps]
        case .success:
          break
        }
        try? await Task.sleep(for: .milliseconds(160))
        _ = await evalJSON(Self.elementHelperJS)
        executedSteps += 1

        let cap = await checkCaptcha()
        if cap["detected"] as? Bool == true {
          return await buildCaptchaPause(cap, defaultShotPath: defaultShotPath, screenshots: &screenshots, executedSteps: executedSteps, fallbackUrl: urlStr)
        }
        continue
      }

      // Before any interactive op, check CAPTCHA again
      let preCap = await checkCaptcha()
      if preCap["detected"] as? Bool == true {
        return await buildCaptchaPause(preCap, defaultShotPath: defaultShotPath, screenshots: &screenshots, executedSteps: executedSteps)
      }

      if op == "propose_submit" {
        let shotPath = (step["path"] as? String).flatMap { $0.isEmpty ? nil : $0 } ?? defaultShotPath
        if !shotPath.isEmpty, let s = await capturePNG(to: shotPath) {
          screenshots.append(s)
        }
        var snap = await extractSnapshot()
        snap["ok"] = false
        snap["paused"] = "SUBMIT_REQUIRES_SEAL"
        snap["submit_selector"] = step["selector"] as? String ?? ""
        snap["submit_summary"] = step["summary"] as? String ?? (step["label"] as? String ?? "")
        snap["screenshots"] = screenshots
        snap["steps_executed"] = executedSteps
        return snap
      }

      if op == "fill" {
        let sel = step["selector"] as? String ?? ""
        let val = step["value"] as? String ?? ""
        _ = await evalJSON(Self.elementHelperJS)
        guard let selJsonData = try? JSONSerialization.data(withJSONObject: [sel, val]),
              let selJson = String(data: selJsonData, encoding: .utf8) else {
          return ["ok": false, "error": "fill_encode_failed", "steps_executed": executedSteps]
        }
        let js = """
        (() => {
          const [sel, val] = \(selJson);
          const el = window.__sallimResolve ? window.__sallimResolve(sel) : document.querySelector(sel);
          if (!el) return JSON.stringify({ ok: false, error: "element_not_found", selector: sel });
          el.scrollIntoView({ block: "center" });
          el.focus();
          const tag = el.tagName.toLowerCase();
          if (tag === "textarea") {
            const desc = Object.getOwnPropertyDescriptor(window.HTMLTextAreaElement.prototype, "value");
            if (desc && desc.set) desc.set.call(el, val); else el.value = val;
          } else if (tag === "select") {
            el.value = val;
          } else {
            const desc = Object.getOwnPropertyDescriptor(window.HTMLInputElement.prototype, "value");
            if (desc && desc.set) desc.set.call(el, val); else el.value = val;
          }
          el.dispatchEvent(new Event("input", { bubbles: true }));
          el.dispatchEvent(new Event("change", { bubbles: true }));
          return JSON.stringify({ ok: true, tag, value: el.value });
        })()
        """
        let r = await evalJSON(js)
        if r["ok"] as? Bool != true {
          var snap = await extractSnapshot()
          snap["ok"] = false
          snap["error"] = r["error"] as? String ?? "fill_failed"
          snap["failed_selector"] = sel
          snap["screenshots"] = screenshots
          snap["steps_executed"] = executedSteps
          return snap
        }
        try? await Task.sleep(for: .milliseconds(90))
        executedSteps += 1

        if self.interceptedSubmit {
          return await buildInterceptedSubmitPause(selector: sel, summary: self.interceptedSubmitReason, defaultShotPath: defaultShotPath, screenshots: &screenshots, executedSteps: executedSteps)
        }
        if let jsSub = await checkJSInterceptedSubmit() {
          return await buildInterceptedSubmitPause(selector: sel, summary: jsSub["summary"] as? String ?? "intercepted_submit", defaultShotPath: defaultShotPath, screenshots: &screenshots, executedSteps: executedSteps)
        }
        let postFillCap = await checkCaptcha()
        if postFillCap["detected"] as? Bool == true {
          return await buildCaptchaPause(postFillCap, defaultShotPath: defaultShotPath, screenshots: &screenshots, executedSteps: executedSteps)
        }
        continue
      }

      if op == "click" {
        let sel = step["selector"] as? String ?? ""
        _ = await evalJSON(Self.elementHelperJS)
        guard let selJsonData = try? JSONSerialization.data(withJSONObject: [sel]),
              let selJson = String(data: selJsonData, encoding: .utf8) else {
          return ["ok": false, "error": "click_encode_failed", "steps_executed": executedSteps]
        }
        let js = """
        (() => {
          const [sel] = \(selJson);
          const el = window.__sallimResolve ? window.__sallimResolve(sel) : document.querySelector(sel);
          if (!el) return JSON.stringify({ ok: false, error: "element_not_found", selector: sel });
          const label = ((el.innerText || el.value || el.getAttribute("aria-label") || el.getAttribute("title") || "").replace(/\\s+/g, " ").trim());
          const low = label.toLowerCase();
          const forceFinal = (el.getAttribute("data-sallim-submit") || "").toLowerCase() === "final";
          const dangerRe = /(최종\\s*제출|최종\\s*등록|글\\s*등록|신청\\s*제출|결제하기|결제|송금|이체|주문\\s*확정|구매\\s*확정|계정\\s*삭제|회원\\s*탈퇴|영구\\s*삭제|삭제하기|전송하기|발송하기|^\\s*(?:제출|삭제|전송|등록|발송|submit|delete|send|pay)\\s*$|place\\s*order|pay\\s*now|confirm\\s*payment|delete\\s*account|final\\s*submit)/i;
          const safeRe = /(조회|검색|찾기|필터|탭|상세|보기|열기|닫기|취소|search|filter|query|tab|view)/i;
          const tag = el.tagName.toLowerCase();
          const elType = (el.getAttribute("type") || "").toLowerCase();
          const parentForm = el.form || (el.closest ? el.closest("form") : null);
          const formMethod = parentForm ? ((parentForm.getAttribute("method") || parentForm.method || "get").toUpperCase()) : "";
          const isPostSubmitBtn = (elType === "submit" || (tag === "button" && !elType && parentForm)) && formMethod !== "GET" && formMethod !== "HEAD" && formMethod !== "";
          if (forceFinal || isPostSubmitBtn || (dangerRe.test(low) && !safeRe.test(low))) {
            return JSON.stringify({ ok: false, blocked: "SUBMIT_REQUIRES_SEAL", label, selector: sel });
          }
          el.scrollIntoView({ block: "center" });
          el.focus();
          el.click();
          return JSON.stringify({ ok: true, label, tag });
        })()
        """
        let r = await evalJSON(js)
        if (r["blocked"] as? String) == "SUBMIT_REQUIRES_SEAL" {
          return await buildInterceptedSubmitPause(selector: sel, summary: r["label"] as? String ?? sel, defaultShotPath: defaultShotPath, screenshots: &screenshots, executedSteps: executedSteps)
        }
        if r["ok"] as? Bool != true {
          var snap = await extractSnapshot()
          snap["ok"] = false
          snap["error"] = r["error"] as? String ?? "click_failed"
          snap["failed_selector"] = sel
          snap["screenshots"] = screenshots
          snap["steps_executed"] = executedSteps
          return snap
        }
        try? await Task.sleep(for: .milliseconds(250))
        var waitCycles = 0
        while isNavigating && waitCycles < 30 && Date() < deadline {
          try? await Task.sleep(for: .milliseconds(150))
          waitCycles += 1
        }
        _ = await evalJSON(Self.elementHelperJS)
        executedSteps += 1

        if self.interceptedSubmit {
          return await buildInterceptedSubmitPause(selector: sel, summary: self.interceptedSubmitReason, defaultShotPath: defaultShotPath, screenshots: &screenshots, executedSteps: executedSteps)
        }
        if let jsSub = await checkJSInterceptedSubmit() {
          return await buildInterceptedSubmitPause(selector: sel, summary: jsSub["summary"] as? String ?? "intercepted_submit", defaultShotPath: defaultShotPath, screenshots: &screenshots, executedSteps: executedSteps)
        }
        let postCap = await checkCaptcha()
        if postCap["detected"] as? Bool == true {
          return await buildCaptchaPause(postCap, defaultShotPath: defaultShotPath, screenshots: &screenshots, executedSteps: executedSteps)
        }
        continue
      }

      if op == "press" {
        let sel = step["selector"] as? String ?? ""
        let key = step["key"] as? String ?? "Enter"
        _ = await evalJSON(Self.elementHelperJS)
        guard let argData = try? JSONSerialization.data(withJSONObject: [sel, key]),
              let argJson = String(data: argData, encoding: .utf8) else {
          continue
        }
        let js = """
        (() => {
          const [sel, key] = \(argJson);
          let el = sel ? (window.__sallimResolve ? window.__sallimResolve(sel) : document.querySelector(sel)) : document.activeElement;
          if (!el) el = document.body;
          if (el && el.focus) el.focus();
          const opts = { key, code: key === "Enter" ? "Enter" : key, keyCode: key === "Enter" ? 13 : 0, which: key === "Enter" ? 13 : 0, bubbles: true, cancelable: true };
          el.dispatchEvent(new KeyboardEvent("keydown", opts));
          el.dispatchEvent(new KeyboardEvent("keypress", opts));
          el.dispatchEvent(new KeyboardEvent("keyup", opts));
          if (key === "Enter" && el && el.form) {
            const fm = ((el.form.getAttribute("method") || el.form.method || "get").toUpperCase());
            if (fm !== "GET" && fm !== "HEAD") {
              window.__sallimInterceptedSubmit = window.__sallimInterceptedSubmit || {
                kind: "enter_form_submit",
                method: fm,
                url: el.form.action || location.href,
                summary: "Enter:" + fm
              };
            }
          }
          return JSON.stringify({ ok: true, key });
        })()
        """
        _ = await evalJSON(js)
        try? await Task.sleep(for: .milliseconds(200))
        executedSteps += 1

        if self.interceptedSubmit {
          return await buildInterceptedSubmitPause(selector: sel, summary: self.interceptedSubmitReason, defaultShotPath: defaultShotPath, screenshots: &screenshots, executedSteps: executedSteps)
        }
        if let jsSub = await checkJSInterceptedSubmit() {
          return await buildInterceptedSubmitPause(selector: sel, summary: jsSub["summary"] as? String ?? "intercepted_submit", defaultShotPath: defaultShotPath, screenshots: &screenshots, executedSteps: executedSteps)
        }
        let postPressCap = await checkCaptcha()
        if postPressCap["detected"] as? Bool == true {
          return await buildCaptchaPause(postPressCap, defaultShotPath: defaultShotPath, screenshots: &screenshots, executedSteps: executedSteps)
        }
        continue
      }

      if op == "scroll" {
        let x = step["x"] as? Int ?? 0
        let y = step["y"] as? Int ?? 500
        _ = await evalJSON("(() => { window.scrollBy(\(x), \(y)); return JSON.stringify({ ok: true, scrollY: window.scrollY }); })()")
        try? await Task.sleep(for: .milliseconds(120))
        executedSteps += 1
        let postScrollCap = await checkCaptcha()
        if postScrollCap["detected"] as? Bool == true {
          return await buildCaptchaPause(postScrollCap, defaultShotPath: defaultShotPath, screenshots: &screenshots, executedSteps: executedSteps)
        }
        continue
      }

      if op == "wait" {
        let ms = min(max(step["ms"] as? Int ?? 300, 0), 10000)
        try? await Task.sleep(for: .milliseconds(ms))
        executedSteps += 1
        if self.interceptedSubmit {
          return await buildInterceptedSubmitPause(selector: "", summary: self.interceptedSubmitReason, defaultShotPath: defaultShotPath, screenshots: &screenshots, executedSteps: executedSteps)
        }
        if let jsSub = await checkJSInterceptedSubmit() {
          return await buildInterceptedSubmitPause(selector: "", summary: jsSub["summary"] as? String ?? "intercepted_submit", defaultShotPath: defaultShotPath, screenshots: &screenshots, executedSteps: executedSteps)
        }
        let postWaitCap = await checkCaptcha()
        if postWaitCap["detected"] as? Bool == true {
          return await buildCaptchaPause(postWaitCap, defaultShotPath: defaultShotPath, screenshots: &screenshots, executedSteps: executedSteps)
        }
        continue
      }

      if op == "screenshot" {
        let shotPath = (step["path"] as? String).flatMap { $0.isEmpty ? nil : $0 } ?? defaultShotPath
        if !shotPath.isEmpty, let s = await capturePNG(to: shotPath) {
          screenshots.append(s)
        }
        executedSteps += 1
        continue
      }

      if op == "extract" {
        let preExtractCap = await checkCaptcha()
        if preExtractCap["detected"] as? Bool == true {
          return await buildCaptchaPause(preExtractCap, defaultShotPath: defaultShotPath, screenshots: &screenshots, executedSteps: executedSteps)
        }
        executedSteps += 1
        continue
      }
    }

    // Final safety scan right before final extract!
    if self.interceptedSubmit {
      return await buildInterceptedSubmitPause(selector: "", summary: self.interceptedSubmitReason, defaultShotPath: defaultShotPath, screenshots: &screenshots, executedSteps: executedSteps)
    }
    if let jsSub = await checkJSInterceptedSubmit() {
      return await buildInterceptedSubmitPause(selector: "", summary: jsSub["summary"] as? String ?? "intercepted_submit", defaultShotPath: defaultShotPath, screenshots: &screenshots, executedSteps: executedSteps)
    }
    let finalCap = await checkCaptcha()
    if finalCap["detected"] as? Bool == true {
      return await buildCaptchaPause(finalCap, defaultShotPath: defaultShotPath, screenshots: &screenshots, executedSteps: executedSteps)
    }

    // Ensure at least one final screenshot if default_screenshot_path was requested and none taken yet
    if screenshots.isEmpty && !defaultShotPath.isEmpty {
      if let s = await capturePNG(to: defaultShotPath) {
        screenshots.append(s)
      }
    }

    var snap = await extractSnapshot()
    snap["ok"] = true
    snap["screenshots"] = screenshots
    snap["steps_executed"] = executedSteps
    snap["engine"] = "macOS WKWebView (nonPersistent)"
    return snap
  }
}

@MainActor
func runBrowseRun(_ args: [String]) async -> Int32 {
  guard let specPath = args.first else {
    printJSON(["ok": false, "error": "usage: sallim_native browse-run <spec_json_path>"])
    return 1
  }
  let runner = BrowserRunner()
  let res = await runner.run(specPath: specPath)
  printJSON(res)
  let ok = (res["ok"] as? Bool == true) || (res["paused"] != nil)
  return ok ? 0 : 1
}

@main
struct SallimNative {
  static func main() async {
    let args = Array(CommandLine.arguments.dropFirst())
    guard let cmd = args.first else {
      printJSON(["ok": false, "error": "usage: sallim_native <ocr|pdf-text|seal|tts|stt|render-fixture|qr-svg|html-pdf|pdf-render|browse-run> ..."])
      exit(1)
    }
    let rest = Array(args.dropFirst())
    let code: Int32
    switch cmd {
    case "ocr":
      code = rest.isEmpty ? 1 : runOCR(rest[0])
    case "pdf-text":
      code = rest.isEmpty ? 1 : runPDFText(rest[0])
    case "seal":
      code = runSeal(rest)
    case "tts":
      code = await runTTS(rest)
    case "stt":
      code = await runSTT(rest)
    case "render-fixture":
      code = runRenderFixture(rest)
    case "qr-svg":
      code = runQRSVG(rest)
    case "pdf-render":
      code = runPDFRender(rest)
    case "html-pdf":
      code = await runHTMLPDF(rest)
    case "handoff-clipboard":
      let data = FileHandle.standardInput.readDataToEndOfFile()
      guard data.count <= 16384, let text = String(data: data, encoding: .utf8), !text.isEmpty else {
        exit(1)
      }
      let board = NSPasteboard.general
      board.prepareForNewContents(with: .currentHostOnly)
      code = board.setString(text, forType: .string) ? 0 : 1
    case "browse-run":
      code = await runBrowseRun(rest)
    case "gui-auth":
      code = runGuiAuth(rest)
    case "gui-windows":
      code = runGuiWindows(rest)
    case "gui-inspect":
      code = runGuiInspect(rest)
    case "gui-act":
      code = runGuiAct(rest)
    case "gui-vision-locate":
      code = runGuiVisionLocate(rest)
    case "gui-capture":
      code = runGuiCapture(rest)
    case "gui-render-fixture":
      code = runGuiRenderFixture(rest)
    default:
      printJSON(["ok": false, "error": "unknown_command: \(cmd)"])
      code = 1
    }
    exit(code)
  }
}
