// kordel-vault: 앱 묶음 없이 개발·시험할 때 쓰는 키체인 도우미. 표준입력으로 한 줄 JSON을 받고 한 줄로 답한다.
//
// 비밀값은 명령줄 인자로 받지 않는다(ps에 보인다). 배포 앱에서는 이 도우미를 넣지 않고 Kordel.app이 직접 같은 일을 한다.
// 표준출력으로 비밀을 내주는 도우미가 따로 있으면, 같은 사용자의 아무 프로그램이나 그것을 불러 키를 빼낼 수 있기 때문이다.

import AppKit
import Foundation

@main
struct Main {
    @MainActor static func main() {
        while let line = readLine(strippingNewline: true) {
            guard let m = (try? JSONSerialization.jsonObject(with: Data(line.utf8))) as? [String: Any] else {
                reply(["id": 0, "ok": false, "code": "badRequest", "message": "JSON이 아닙니다."])
                continue
            }
            reply(VaultDesk.handle(m, dialog: { spec in
                _ = NSApplication.shared
                NSApp.setActivationPolicy(.accessory)
                return try KeyDialog.run(spec)
            }))
        }
    }

    static func reply(_ o: [String: Any]) {
        guard let d = try? JSONSerialization.data(withJSONObject: o, options: [.withoutEscapingSlashes, .sortedKeys]) else { return }
        FileHandle.standardOutput.write(d + Data([0x0A]))
    }
}
