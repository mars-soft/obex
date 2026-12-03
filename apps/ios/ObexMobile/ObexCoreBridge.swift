import Foundation
import Obexcore

struct PinnedNodeHTTPResponse {
    let status: Int
    let body: String
    let nextNonce: String
    let serverMac: String
    let tlsCurve: String
    let tlsEkm: String
}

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

private final class SwiftStreamListener: NSObject, ObexcoreStreamListenerProtocol {
    private let connectedHandler: (String, String) -> Bool
    private let eventHandler: (String, String, String) -> Void
    private let errorHandler: (Bool, String) -> Void

    init(
        onConnected: @escaping (String, String) -> Bool,
        onEvent: @escaping (String, String, String) -> Void,
        onError: @escaping (Bool, String) -> Void
    ) {
        self.connectedHandler = onConnected
        self.eventHandler = onEvent
        self.errorHandler = onError
    }

    func onConnected(_ serverMac: String?, tlsEkm: String?) -> Bool {
        connectedHandler(serverMac ?? "", tlsEkm ?? "")
    }

    func onEvent(_ id_: String?, eventType: String?, data: String?) {
        eventHandler(id_ ?? "", eventType ?? "", data ?? "")
    }

    func onError(_ fatal: Bool, message: String?) {
        errorHandler(fatal, message ?? "")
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

    static func pinnedNodePairComplete(
        url: String,
        spkiPinHex: String,
        token: String,
        deviceId: String,
        name: String,
        alg: String,
        publicPem: String,
        timeoutMs: Int = 15_000
    ) throws -> PinnedNodeHTTPResponse {
        var err: NSError?
        let raw = ObexcorePinnedNodePairComplete(url, spkiPinHex, token, deviceId, name, alg, publicPem, timeoutMs, &err)
        if let err {
            throw err
        }
        return try parsePinnedNodeResponse(raw)
    }

    static func pinnedNodeRequest(
        method: String,
        url: String,
        spkiPinHex: String,
        headers: [String: String],
        body: String,
        timeoutMs: Int = 15_000
    ) throws -> PinnedNodeHTTPResponse {
        let hdrData = try JSONSerialization.data(withJSONObject: headers)
        let hdrJSON = String(data: hdrData, encoding: .utf8) ?? "{}"
        var err: NSError?
        let raw = ObexcorePinnedNodeRequest(method, url, spkiPinHex, hdrJSON, body, timeoutMs, &err)
        if let err {
            throw err
        }
        return try parsePinnedNodeResponse(raw)
    }

    private static func parsePinnedNodeResponse(_ raw: String) throws -> PinnedNodeHTTPResponse {
        guard let data = raw.data(using: .utf8),
              let obj = try JSONSerialization.jsonObject(with: data) as? [String: Any] else {
            throw NSError(domain: "obex", code: 5, userInfo: [NSLocalizedDescriptionKey: "Invalid node transport response"])
        }
        return PinnedNodeHTTPResponse(
            status: obj["status"] as? Int ?? 0,
            body: obj["body"] as? String ?? "",
            nextNonce: obj["nextNonce"] as? String ?? "",
            serverMac: obj["serverMac"] as? String ?? "",
            tlsCurve: obj["tlsCurve"] as? String ?? "",
            tlsEkm: obj["tlsEkm"] as? String ?? ""
        )
    }

    static func startPinnedNodeStream(
        url: String,
        spkiPinHex: String,
        headers: [String: String],
        onConnected: @escaping (String, String) -> Bool,
        onEvent: @escaping (String, String, String) -> Void,
        onError: @escaping (Bool, String) -> Void
    ) throws -> ObexcoreStreamHandle {
        let hdrData = try JSONSerialization.data(withJSONObject: headers)
        let hdrJSON = String(data: hdrData, encoding: .utf8) ?? "{}"
        let listener = SwiftStreamListener(onConnected: onConnected, onEvent: onEvent, onError: onError)
        guard let handle = ObexcoreStartPinnedNodeStream(url, spkiPinHex, hdrJSON, listener) else {
            throw NSError(domain: "obex", code: 6, userInfo: [NSLocalizedDescriptionKey: "Failed to start node stream"])
        }
        return handle
    }
}
