// macOS 키체인에만 자격증명을 두는 보관함. Kordel.app과 kordel-vault(개발용 도우미)가 함께 컴파일한다.
//
// - 서비스 이름은 app.kordel.credentials 하나. 다른 앱의 항목은 읽지도 지우지도 않는다.
// - 로그인 키체인이 열려 있을 때만 읽을 수 있고 iCloud로 옮겨 가지 않는다. 다른 앱이 읽으려 하면 macOS가 막는다.
// - Developer ID로 서명한 뒤에는 데이터 보호 키체인(kSecUseDataProtectionKeychain)으로 옮긴다. 임시 서명으로는 쓸 수 없다(TN3137).
// - 키를 붙여 넣는 창은 여기서 직접 띄운다. 웹 화면(마루)에는 키가 지나가지 않고 끝 네 글자만 보인다.

import AppKit
import Foundation
import Security

struct VaultError: Error {
    let code: String
    let message: String

    static func from(_ s: OSStatus) -> VaultError {
        let text = SecCopyErrorMessageString(s, nil) as String? ?? "OSStatus \(s)"
        switch s {
        case errSecItemNotFound: return .init(code: "notFound", message: "저장된 연결이 없습니다.")
        case errSecInteractionNotAllowed, errSecAuthFailed, errSecUserCanceled: return .init(code: "locked", message: "키체인이 잠겨 있거나 허락되지 않았습니다.")
        default: return .init(code: "keychain", message: text)
        }
    }
}

enum Vault {
    static let service = "app.kordel.credentials"

    #if KORDEL_TEST_HOOKS
    // 시험 빌드에서만 임시 키체인 파일을 쓴다. 배포 빌드에는 이 통로가 없다.
    static let testKeychain: SecKeychain? = {
        guard let path = ProcessInfo.processInfo.environment["KORDEL_VAULT_KEYCHAIN"], !path.isEmpty else { return nil }
        var kc: SecKeychain?
        if FileManager.default.fileExists(atPath: path) {
            guard SecKeychainOpen(path, &kc) == errSecSuccess else { return nil }
        } else {
            guard SecKeychainCreate(path, 4, "test", false, nil, &kc) == errSecSuccess else { return nil }
        }
        SecKeychainUnlock(kc, 4, "test", true)
        return kc
    }()
    #endif

    private static func base(_ account: String?) -> [CFString: Any] {
        var q: [CFString: Any] = [kSecClass: kSecClassGenericPassword, kSecAttrService: service]
        if let account { q[kSecAttrAccount] = account }
        return q
    }

    private static func search(_ account: String?) -> [CFString: Any] {
        var q = base(account)
        #if KORDEL_TEST_HOOKS
        if let k = testKeychain { q[kSecMatchSearchList] = [k] }
        #endif
        return q
    }

    static func validAccount(_ a: String) -> Bool {
        a.range(of: "^[a-z0-9_-]{1,40}(:[a-z0-9_-]{1,40})?$", options: .regularExpression) != nil
    }

    /// meta에는 화면에 보여도 되는 것만 넣는다(종류·끝 네 글자·만든 때).
    static func put(_ account: String, _ secret: Data, meta: [String: Any], label: String) throws {
        guard validAccount(account) else { throw VaultError(code: "badRequest", message: "계정 이름이 올바르지 않습니다.") }
        guard !secret.isEmpty, secret.count <= 65536 else { throw VaultError(code: "badRequest", message: "빈 값이거나 너무 깁니다.") }
        let comment = String(decoding: try JSONSerialization.data(withJSONObject: meta, options: [.sortedKeys]), as: UTF8.self)
        let change: [CFString: Any] = [kSecValueData: secret, kSecAttrComment: comment, kSecAttrLabel: label]
        var s = SecItemUpdate(search(account) as CFDictionary, change as CFDictionary)
        if s == errSecItemNotFound {
            var q = base(account).merging(change) { $1 }
            q[kSecAttrDescription] = "Kordel 연결"
            q[kSecAttrSynchronizable] = false
            q[kSecAttrAccessible] = kSecAttrAccessibleWhenUnlockedThisDeviceOnly
            #if KORDEL_TEST_HOOKS
            if let k = testKeychain { q[kSecUseKeychain] = k; q[kSecAttrAccessible] = nil; q[kSecAttrSynchronizable] = nil }
            #endif
            s = SecItemAdd(q as CFDictionary, nil)
        }
        guard s == errSecSuccess else { throw VaultError.from(s) }
    }

    static func get(_ account: String) throws -> Data {
        var q = search(account)
        q[kSecReturnData] = true
        q[kSecMatchLimit] = kSecMatchLimitOne
        var out: CFTypeRef?
        let s = SecItemCopyMatching(q as CFDictionary, &out)
        guard s == errSecSuccess, let d = out as? Data else { throw VaultError.from(s) }
        return d
    }

    static func delete(_ account: String) throws {
        let s = SecItemDelete(search(account) as CFDictionary)
        guard s == errSecSuccess || s == errSecItemNotFound else { throw VaultError.from(s) }
    }

    /// 비밀값은 읽지 않고 이름표만 모은다. 그래서 키체인 허락 창이 뜨지 않는다.
    static func list() throws -> [[String: Any]] {
        var q = search(nil)
        q[kSecReturnAttributes] = true
        q[kSecMatchLimit] = kSecMatchLimitAll
        var out: CFTypeRef?
        let s = SecItemCopyMatching(q as CFDictionary, &out)
        if s == errSecItemNotFound { return [] }
        guard s == errSecSuccess, let rows = out as? [[CFString: Any]] else { throw VaultError.from(s) }
        return rows.compactMap { r in
            guard let a = r[kSecAttrAccount] as? String else { return nil }
            let c = (r[kSecAttrComment] as? String).flatMap { try? JSONSerialization.jsonObject(with: Data($0.utf8)) as? [String: Any] } ?? [:]
            return ["account": a, "label": r[kSecAttrLabel] as? String ?? "", "meta": c]
        }.sorted { ($0["account"] as! String) < ($1["account"] as! String) }
    }

    static func wipe() throws -> Int {
        let all = try list()
        for r in all { try delete(r["account"] as! String) }
        return all.count
    }
}

/// 키를 붙여 넣는 네이티브 창. 값은 곧바로 키체인에 넣고 끝 네 글자만 돌려준다.
@MainActor
enum KeyDialog {
    struct Spec {
        var account: String
        var title: String
        var help: String
        var pageURL: String
        var prefix: String
    }

    static func build(_ spec: Spec) -> (NSAlert, NSSecureTextField) {
        let a = NSAlert()
        a.messageText = "\(spec.title) 연결"
        a.informativeText = spec.help
        a.addButton(withTitle: "연결")
        a.addButton(withTitle: "취소")
        if !spec.pageURL.isEmpty { a.addButton(withTitle: "키 만드는 곳 열기") }
        let f = NSSecureTextField(frame: NSRect(x: 0, y: 0, width: 340, height: 24))
        f.placeholderString = spec.prefix.isEmpty ? "키 붙여넣기" : "\(spec.prefix)…"
        f.setAccessibilityLabel("\(spec.title) 키")
        a.accessoryView = f
        a.window.initialFirstResponder = f
        return (a, f)
    }

    /// 모양을 보고 키체인에 넣은 뒤, 복사해 둔 키가 클립보드에 남아 있으면 지운다.
    nonisolated static func accept(_ typed: String, _ spec: Spec, clipboard: NSPasteboard) throws -> [String: Any] {
        let key = typed.trimmingCharacters(in: .whitespacesAndNewlines)
        guard key.count >= 8, key.rangeOfCharacter(from: .whitespacesAndNewlines) == nil, spec.prefix.isEmpty || key.hasPrefix(spec.prefix) else {
            throw VaultError(code: "badKey", message: "\(spec.title) 키 모양이 아닙니다. 다시 붙여 넣어 주세요.")
        }
        var meta: [String: Any] = ["kind": "api_key", "last4": String(key.suffix(4)), "created": Int(Date().timeIntervalSince1970)]
        try Vault.put(spec.account, Data(key.utf8), meta: meta, label: "Kordel · \(spec.title)")
        if clipboard.string(forType: .string)?.trimmingCharacters(in: .whitespacesAndNewlines) == key {
            clipboard.clearContents()
            meta["clipboardCleared"] = true
        }
        return meta
    }

    static func run(_ spec: Spec) throws -> [String: Any]? {
        #if KORDEL_TEST_HOOKS
        // 시험 빌드에서만: 창 대신 정해 둔 키를 넣고, 사용자의 클립보드 대신 이름 붙인 클립보드를 쓴다
        if let k = ProcessInfo.processInfo.environment["KORDEL_FAKE_KEY"] {
            let pb = NSPasteboard(name: .init("kordel-test-\(getpid())"))
            pb.clearContents()
            pb.setString(k, forType: .string)
            defer { pb.releaseGlobally() }
            return try accept(k, spec, clipboard: pb)
        }
        #endif
        NSApp.activate(ignoringOtherApps: true)
        let (a, f) = build(spec)
        while true {
            switch a.runModal() {
            case .alertFirstButtonReturn:
                let typed = f.stringValue
                f.stringValue = ""
                do { return try accept(typed, spec, clipboard: .general) } catch let e as VaultError where e.code == "badKey" { a.informativeText = e.message }
            case .alertThirdButtonReturn:
                if let u = URL(string: spec.pageURL), u.scheme == "https" { NSWorkspace.shared.open(u) }
            default:
                return nil
            }
        }
    }
}

/// 한 줄 JSON 요청 처리. 앱에서는 자식(파이썬)에게만 물려준 소켓으로, 개발 중에는 표준입출력으로 부른다.
enum VaultDesk {
    static func handle(_ m: [String: Any], dialog: ((KeyDialog.Spec) throws -> [String: Any]?)? = nil) -> [String: Any] {
        let account = m["account"] as? String ?? ""
        var out: [String: Any] = ["id": m["id"] ?? 0, "ok": true]
        do {
            switch m["op"] as? String ?? "" {
            case "put":
                guard let s = m["secret"] as? String else { throw VaultError(code: "badRequest", message: "값이 없습니다.") }
                try Vault.put(account, Data(s.utf8), meta: m["meta"] as? [String: Any] ?? [:], label: m["label"] as? String ?? "Kordel")
            case "get":
                out["secret"] = String(decoding: try Vault.get(account), as: UTF8.self)
            case "delete":
                try Vault.delete(account)
            case "list":
                out["items"] = try Vault.list()
            case "wipe":
                out["removed"] = try Vault.wipe()
            case "browse":
                // 로그인은 앱 안의 웹 화면이 아니라 사용자의 기본 브라우저에서 한다(RFC 8252)
                guard let u = URL(string: m["url"] as? String ?? ""), u.scheme == "https", u.host != nil else { throw VaultError(code: "badRequest", message: "https 주소만 열 수 있습니다.") }
                guard NSWorkspace.shared.open(u) else { throw VaultError(code: "noUI", message: "브라우저를 열지 못했습니다.") }
            case "connect":
                guard let dialog else { throw VaultError(code: "noUI", message: "이 실행에서는 창을 띄울 수 없습니다.") }
                let spec = KeyDialog.Spec(account: account, title: m["title"] as? String ?? account, help: m["help"] as? String ?? "", pageURL: m["page"] as? String ?? "", prefix: m["prefix"] as? String ?? "")
                guard Vault.validAccount(account) else { throw VaultError(code: "badRequest", message: "계정 이름이 올바르지 않습니다.") }
                guard let meta = try dialog(spec) else { throw VaultError(code: "cancelled", message: "취소했습니다.") }
                out["meta"] = meta
            default:
                throw VaultError(code: "badRequest", message: "모르는 요청입니다.")
            }
        } catch let e as VaultError {
            return ["id": m["id"] ?? 0, "ok": false, "code": e.code, "message": e.message]
        } catch {
            return ["id": m["id"] ?? 0, "ok": false, "code": "unknown", "message": "\(type(of: error))"]
        }
        return out
    }
}
