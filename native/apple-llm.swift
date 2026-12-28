// apple-llm: macOS 내장 모델을 한 줄 JSON으로 주고받는 작은 도우미.
//
//   apple-llm status            상태와 못 쓰는 까닭
//   apple-llm ask "질문"         한 번 묻기
//   apple-llm serve             표준입출력으로 세션 유지 (Kordel이 자식 프로세스로 실행)
//
// 네트워크를 쓰지 않고, 파일도 쓰지 않는다. 부모가 사라지면(표준입력이 닫히면) 스스로 끝난다.

import Foundation
#if canImport(FoundationModels)
import FoundationModels
#endif

let outLock = NSLock()

func emit(_ obj: [String: Any]) {
    guard let data = try? JSONSerialization.data(withJSONObject: obj, options: [.withoutEscapingSlashes, .sortedKeys]) else { return }
    outLock.lock()
    defer { outLock.unlock() }
    FileHandle.standardOutput.write(data + Data([0x0A]))
}

#if canImport(FoundationModels)
@available(macOS 26.0, *)
actor ToolDesk {
    private var waiting: [String: CheckedContinuation<String, Error>] = [:]
    private var n = 0
    private var early: [String: Result<String, Error>] = [:]

    func ask(_ request: Any, _ name: String, _ args: String) async throws -> String {
        n += 1
        let call = "c\(n)"
        let parsed = (try? JSONSerialization.jsonObject(with: Data(args.utf8))) ?? [:]
        return try await withCheckedThrowingContinuation { k in
            waiting[call] = k
            emit(["ev": "tool", "id": request, "call": call, "name": name, "args": parsed])
        }
    }

    func answer(_ call: String, _ result: Result<String, Error>) {
        waiting.removeValue(forKey: call)?.resume(with: result)
    }

    func dropAll() {
        for k in waiting.values { k.resume(throwing: CancellationError()) }
        waiting = [:]
    }
}

struct Aborted: Error, CustomStringConvertible { let description: String }

@available(macOS 26.0, *)
final class Server: @unchecked Sendable {
    let desk = ToolDesk()
    var session: LanguageModelSession?
    var running: Task<Void, Never>?
    var requestID: Any = 0

    func options(_ m: [String: Any]) -> GenerationOptions {
        let t = m["temperature"] as? Double ?? 0
        return GenerationOptions(sampling: t == 0 ? .greedy : nil, temperature: t == 0 ? nil : t, maximumResponseTokens: m["max_tokens"] as? Int)
    }

    func handle(_ m: [String: Any]) async {
        let id = m["id"] ?? 0
        switch m["op"] as? String ?? "" {
        case "status":
            emit(["ev": "done", "id": id, "status": AppleStatus.current().json])
        case "open":
            await open(id, m)
        case "respond", "step":
            guard let session else { emit(["ev": "error", "id": id, "code": "noSession", "message": "open first"]); return }
            running = Task { await self.generate(id, m, session) }
        case "tool_result":
            await desk.answer(m["call"] as? String ?? "", .success(m["content"] as? String ?? ""))
        case "tool_abort":
            await desk.answer(m["call"] as? String ?? "", .failure(Aborted(description: m["message"] as? String ?? "aborted")))
        case "cancel":
            running?.cancel()
            await desk.dropAll()
        case "count":
            await count(id, m)
        default:
            emit(["ev": "error", "id": id, "code": "badRequest", "message": "unknown op"])
        }
    }

    func open(_ id: Any, _ m: [String: Any]) async {
        do {
            let model = SystemLanguageModel(guardrails: (m["permissive"] as? Bool ?? false) ? .permissiveContentTransformations : .default)
            let desk = self.desk
            let tools: [any Tool] = try (m["tools"] as? [[String: Any]] ?? []).map { t in
                let name = t["name"] as? String ?? ""
                return BridgedTool(
                    name: name, description: t["description"] as? String ?? "",
                    parameters: try SchemaBridge.generation(t["schema"] as? [String: Any] ?? [:], name: name),
                    ask: { [weak self] n, a in try await desk.ask(self?.requestID ?? 0, n, a) })
            }
            let text = m["instructions"] as? String ?? ""
            let s = LanguageModelSession(model: model, tools: tools, instructions: text)
            if m["prewarm"] as? Bool ?? true { s.prewarm() }
            session = s
            var out: [String: Any] = ["ev": "done", "id": id, "contextSize": model.contextSize]
            if #available(macOS 26.4, *) {
                out["instructionTokens"] = (try? await model.tokenCount(for: Instructions(text))) ?? -1
                out["toolTokens"] = tools.isEmpty ? 0 : (try? await model.tokenCount(for: tools)) ?? -1
            }
            emit(out)
        } catch {
            let (c, d) = appleErrorCode(error)
            emit(["ev": "error", "id": id, "code": c, "message": d])
        }
    }

    func generate(_ id: Any, _ m: [String: Any], _ session: LanguageModelSession) async {
        requestID = id
        let prompt = m["prompt"] as? String ?? ""
        let t0 = Date()
        var first = 0.0
        do {
            if let schema = m["schema"] as? [String: Any] {
                let g = try SchemaBridge.generation(schema, name: m["schema_name"] as? String ?? "Step")
                let r = try await session.respond(to: prompt, schema: g, includeSchemaInPrompt: m["include_schema"] as? Bool ?? true, options: options(m))
                let obj = (try? JSONSerialization.jsonObject(with: Data(r.content.jsonString.utf8))) ?? [:]
                await finish(id, ["json": obj], t0, first, session)
                return
            }
            var shown = ""
            for try await snap in session.streamResponse(to: prompt, options: options(m)) {
                let now = snap.content
                if first == 0, !now.isEmpty { first = Date().timeIntervalSince(t0) }
                if now.hasPrefix(shown) {
                    let add = String(now.dropFirst(shown.count))
                    if !add.isEmpty { emit(["ev": "delta", "id": id, "text": add]) }
                } else {
                    emit(["ev": "replace", "id": id, "text": now])
                }
                shown = now
            }
            await finish(id, ["text": shown], t0, first, session)
        } catch {
            let (c, d) = appleErrorCode(error)
            emit(["ev": "error", "id": id, "code": c, "message": d, "ms": Int(Date().timeIntervalSince(t0) * 1000)])
        }
    }

    func finish(_ id: Any, _ extra: [String: Any], _ t0: Date, _ first: Double, _ session: LanguageModelSession) async {
        var out: [String: Any] = ["ev": "done", "id": id, "ms": Int(Date().timeIntervalSince(t0) * 1000), "ttft_ms": Int(first * 1000)]
        if #available(macOS 26.4, *) {
            out["transcriptTokens"] = (try? await SystemLanguageModel.default.tokenCount(for: Array(session.transcript))) ?? -1
        }
        emit(out.merging(extra) { a, _ in a })
    }

    func count(_ id: Any, _ m: [String: Any]) async {
        guard #available(macOS 26.4, *) else { emit(["ev": "done", "id": id, "tokens": -1]); return }
        let n = (try? await SystemLanguageModel.default.tokenCount(for: m["text"] as? String ?? "")) ?? -1
        emit(["ev": "done", "id": id, "tokens": n])
    }
}
#endif

func usage() -> Never {
    FileHandle.standardError.write(Data("usage: apple-llm status | ask <text> | serve\n".utf8))
    exit(64)
}

@main
struct Main {
    static func main() async {
        let args = Array(CommandLine.arguments.dropFirst())
        switch args.first ?? "" {
        case "status":
            emit(AppleStatus.current().json)
        case "ask":
            let st = AppleStatus.current()
            guard st.available, #available(macOS 26.0, *) else { emit(st.json); exit(3) }
            #if canImport(FoundationModels)
            do {
                let r = try await LanguageModelSession(instructions: "간결하고 정직한 한국어로 답하세요. 모르면 모른다고 하세요.").respond(to: args.dropFirst().joined(separator: " "))
                print(r.content)
            } catch {
                let (c, d) = appleErrorCode(error)
                emit(["ok": false, "code": c, "message": d])
                exit(1)
            }
            #endif
        case "serve":
            let st = AppleStatus.current()
            emit(["ev": "hello", "status": st.json])
            guard st.available, #available(macOS 26.0, *) else { exit(3) }
            #if canImport(FoundationModels)
            let server = Server()
            for await line in lines() {
                guard let m = (try? JSONSerialization.jsonObject(with: Data(line.utf8))) as? [String: Any] else {
                    emit(["ev": "error", "id": 0, "code": "badRequest", "message": "not JSON"])
                    continue
                }
                await server.handle(m)
            }
            #endif
        default:
            usage()
        }
        exit(0)
    }

    static func lines() -> AsyncStream<String> {
        AsyncStream { k in
            Thread.detachNewThread {
                while let l = readLine(strippingNewline: true) { if !l.isEmpty { k.yield(l) } }
                k.finish()
            }
        }
    }
}
