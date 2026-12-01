import Foundation
import Obexcore

private final class SwiftCredentialSource: NSObject, ObexcoreCredentialSourceProtocol {
    private let creds: [String: (VaultCredMeta, VaultSecret)]

    init(creds: [String: (VaultCredMeta, VaultSecret)]) {
        self.creds = creds
    }

    func getCredential(_ ref: String?) throws -> ObexcoreCredentialPayload {
        guard let key = ref, let pair = creds[key] else {
            throw NSError(
                domain: "obex",
                code: 1,
                userInfo: [NSLocalizedDescriptionKey: "Missing vault token: \(ref ?? "")"]
            )
        }
        let payload = ObexcoreCredentialPayload()
        payload.provider = pair.0.provider
        payload.token = pair.1.token
        payload.secretKey = pair.1.secretKey
        payload.sessionToken = pair.1.sessionToken
        payload.customHosts = pair.0.allowedHosts.joined(separator: ",")
        return payload
    }
}

private final class SwiftStepListener: NSObject, ObexcoreStepListenerProtocol {
    private let handler: (StepProgressUpdate) -> Void
    private let lock = NSLock()
    private var lastError = ""

    init(handler: @escaping (StepProgressUpdate) -> Void) {
        self.handler = handler
    }

    func onStep(_ stepID: String?, status: String?, message: String?) {
        let st = status ?? ""
        let msg = message ?? ""
        if st == "FAILED", !msg.isEmpty {
            lock.lock()
            lastError = msg
            lock.unlock()
        }
        handler(StepProgressUpdate(
            stepId: stepID ?? "",
            status: st,
            message: msg
        ))
    }

    func lastErrorMessage() -> String {
        lock.lock()
        defer { lock.unlock() }
        return lastError
    }
}

enum ObexCoreBridge {
    static func loadCatalog() -> [ProviderCatalogItem] {
        let raw = ObexcoreCatalogJSON()
        guard let data = raw.data(using: .utf8),
              let items = try? JSONDecoder().decode([ProviderCatalogItem].self, from: data) else {
            return []
        }
        return items
    }

    static func inspectPlaybook(_ wrapperJSON: String) -> PlaybookSummaryModel? {
        var err: NSError?
        let raw = ObexcoreInspectPlaybook(wrapperJSON, &err)
        guard err == nil, let data = raw.data(using: .utf8) else { return nil }
        return try? JSONDecoder().decode(PlaybookSummaryModel.self, from: data)
    }

    static func canonicalSha256(_ wrapperJSON: String) -> String {
        ObexcoreCanonicalSHA256(wrapperJSON)
    }

    static func isPlaybookPinned(_ wrapperJSON: String, pinnedSha: String) -> Bool {
        ObexcoreIsPlaybookPinned(wrapperJSON, pinnedSha)
    }

    static func executePlaybook(
        wrapperJSON: String,
        pinnedSha: String,
        dryRun: Bool,
        creds: [String: (VaultCredMeta, VaultSecret)],
        onProgress: @escaping (StepProgressUpdate) -> Void
    ) -> (Bool, String) {
        let src = SwiftCredentialSource(creds: creds)
        let listener = SwiftStepListener(handler: onProgress)
        var err: NSError?
        let receiptJSON = ObexcoreExecutePlaybook(wrapperJSON, pinnedSha, dryRun, src, listener, &err)
        if let err {
            onProgress(StepProgressUpdate(stepId: "approval", status: "FAILED", message: err.localizedDescription))
            return (false, err.localizedDescription)
        }
        guard let data = receiptJSON.data(using: .utf8),
              let obj = try? JSONSerialization.jsonObject(with: data) as? [String: Any] else {
            return (false, listener.lastErrorMessage())
        }
        return ((obj["status"] as? String) == "ok", listener.lastErrorMessage())
    }

    static func testCredential(meta: VaultCredMeta, secret: VaultSecret, prov: ProviderCatalogItem) -> (Bool, String) {
        let payload = ObexcoreCredentialPayload()
        payload.provider = prov.id
        payload.token = secret.token
        payload.secretKey = secret.secretKey
        payload.sessionToken = secret.sessionToken
        payload.customHosts = (prov.allowCustomHost == true) ? meta.allowedHosts.joined(separator: ",") : ""
        var err: NSError?
        let msg = ObexcoreTestCredential(prov.id, payload, &err)
        if let err {
            return (false, err.localizedDescription)
        }
        return (true, msg)
    }
}
