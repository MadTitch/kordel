// macOS 내장 온디바이스 모델(FoundationModels) 상태 판정과 도구 다리.
// apple-llm(명령줄 도우미)과 Kordel.app이 같은 파일을 함께 컴파일한다.
//
// - `SystemLanguageModel`만 쓴다. 같은 프레임워크에 서버 모델이 추가되더라도 이 파일은 그쪽을 부르지 않는다.
// - 프레임워크를 약하게 연결해, FoundationModels가 없는 구형 macOS에서도 실행되어 까닭을 알려 준다.

import Foundation
#if canImport(FoundationModels)
import FoundationModels
#endif

struct AppleStatus {
    var available = false
    var reason = ""          // osTooOld | deviceNotEligible | appleIntelligenceNotEnabled | modelNotReady | unknown
    var contextSize = 0
    var languages: [String] = []
    var localeSupported = false

    static func current() -> AppleStatus {
        var s = AppleStatus()
        #if KORDEL_TEST_HOOKS
        // 시험 빌드에만 들어가는 통로. 배포 빌드에는 이 코드가 없다.
        if let fake = ProcessInfo.processInfo.environment["KORDEL_FAKE_APPLE_REASON"], !fake.isEmpty {
            s.reason = fake
            return s
        }
        #endif
        guard #available(macOS 26.0, *) else {
            s.reason = "osTooOld"
            return s
        }
        #if canImport(FoundationModels)
        let model = SystemLanguageModel.default
        switch model.availability {
        case .available:
            s.available = true
        case .unavailable(let why):
            switch why {
            case .deviceNotEligible: s.reason = "deviceNotEligible"
            case .appleIntelligenceNotEnabled: s.reason = "appleIntelligenceNotEnabled"
            case .modelNotReady: s.reason = "modelNotReady"
            @unknown default: s.reason = "unknown"
            }
        }
        s.contextSize = model.contextSize
        s.languages = model.supportedLanguages.compactMap { $0.languageCode?.identifier }.sorted()
        s.localeSupported = model.supportsLocale(Locale.current)
        #else
        s.reason = "osTooOld"
        #endif
        return s
    }

    var json: [String: Any] {
        let v = ProcessInfo.processInfo.operatingSystemVersion
        #if arch(arm64)
        let arch = "arm64"
        #else
        let arch = "x86_64"
        #endif
        return [
            "available": available, "reason": reason, "contextSize": contextSize,
            "languages": Array(Set(languages)).sorted(), "locale": Locale.current.identifier, "localeSupported": localeSupported,
            "os": "\(v.majorVersion).\(v.minorVersion).\(v.patchVersion)", "arch": arch, "onDevice": true,
        ]
    }
}

#if canImport(FoundationModels)

/// JSON Schema → 생성 제약. `@Generable` 매크로는 Xcode에만 있어 명령줄 도구만으로는 쓸 수 없다.
@available(macOS 26.0, *)
enum SchemaBridge {
    static func generation(_ schema: [String: Any], name: String) throws -> GenerationSchema {
        try GenerationSchema(root: dynamic(schema, name), dependencies: [])
    }

    static func dynamic(_ s: [String: Any], _ name: String) -> DynamicGenerationSchema {
        let desc = s["description"] as? String
        if let any = (s["oneOf"] ?? s["anyOf"]) as? [[String: Any]] {
            return DynamicGenerationSchema(name: name, description: desc, anyOf: any.enumerated().map { dynamic($0.element, "\(name)_\($0.offset)") })
        }
        if let choices = s["enum"] as? [String] {
            return DynamicGenerationSchema(name: name, description: desc, anyOf: choices)
        }
        switch (s["type"] as? String) ?? "string" {
        case "integer":
            var g: [GenerationGuide<Int>] = []
            if let lo = s["minimum"] as? Int, let hi = s["maximum"] as? Int { g = [.range(lo...hi)] } else if let lo = s["minimum"] as? Int { g = [.minimum(lo)] }
            return DynamicGenerationSchema(type: Int.self, guides: g)
        case "number": return DynamicGenerationSchema(type: Double.self)
        case "boolean": return DynamicGenerationSchema(type: Bool.self)
        case "array":
            let item = (s["items"] as? [String: Any]) ?? ["type": "string"]
            return DynamicGenerationSchema(arrayOf: dynamic(item, name + "_item"), minimumElements: s["minItems"] as? Int, maximumElements: s["maxItems"] as? Int)
        case "object":
            let props = (s["properties"] as? [String: Any]) ?? [:]
            let required = Set((s["required"] as? [String]) ?? [])
            let order = (s["x-order"] as? [String]) ?? props.keys.sorted()  // 먼저 채울 칸을 정할 수 있게 한다
            return DynamicGenerationSchema(name: name, description: desc, properties: order.compactMap { key in
                guard let p = props[key] as? [String: Any] else { return nil }
                return .init(name: key, description: p["description"] as? String, schema: dynamic(p, "\(name)_\(key)"), isOptional: !required.contains(key))
            })
        default: return DynamicGenerationSchema(type: String.self)
        }
    }
}

/// 모델이 부른 도구를 바깥(파이썬 디스패처)으로 넘기고 결과를 기다린다.
@available(macOS 26.0, *)
struct BridgedTool: Tool {
    let name: String
    let description: String
    let parameters: GenerationSchema
    let ask: @Sendable (String, String) async throws -> String

    func call(arguments: GeneratedContent) async throws -> String {
        try await ask(name, arguments.jsonString)
    }
}

@available(macOS 26.0, *)
func appleErrorCode(_ error: Error) -> (String, String) {
    if let e = error as? LanguageModelSession.ToolCallError {
        return ("toolCall", "\(e.underlyingError)")
    }
    guard let e = error as? LanguageModelSession.GenerationError else {
        return (error is CancellationError ? "cancelled" : "unknown", "\(error)")
    }
    switch e {
    case .exceededContextWindowSize(let c): return ("exceededContextWindowSize", c.debugDescription)
    case .assetsUnavailable(let c): return ("assetsUnavailable", c.debugDescription)
    case .guardrailViolation(let c): return ("guardrailViolation", c.debugDescription)
    case .unsupportedGuide(let c): return ("unsupportedGuide", c.debugDescription)
    case .unsupportedLanguageOrLocale(let c): return ("unsupportedLanguageOrLocale", c.debugDescription)
    case .decodingFailure(let c): return ("decodingFailure", c.debugDescription)
    case .rateLimited(let c): return ("rateLimited", c.debugDescription)
    case .concurrentRequests(let c): return ("concurrentRequests", c.debugDescription)
    case .refusal(_, let c): return ("refusal", c.debugDescription)
    @unknown default: return ("unknown", "\(e)")
    }
}
#endif
