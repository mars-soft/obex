import Foundation
import Obexcore

struct PairedNode: Codable {
    let host: String
    let spkiPinHex: String
    let deviceId: String
    let pqAuth: Bool

    enum CodingKeys: String, CodingKey {
        case host, spkiPinHex, deviceId, pqAuth
    }

    init(host: String, spkiPinHex: String, deviceId: String, pqAuth: Bool = false) {
        self.host = host
        self.spkiPinHex = spkiPinHex
        self.deviceId = deviceId
        self.pqAuth = pqAuth
    }

    init(from decoder: Decoder) throws {
        let c = try decoder.container(keyedBy: CodingKeys.self)
        self.host = try c.decode(String.self, forKey: .host)
        self.spkiPinHex = try c.decode(String.self, forKey: .spkiPinHex)
        self.deviceId = try c.decode(String.self, forKey: .deviceId)
        self.pqAuth = try c.decodeIfPresent(Bool.self, forKey: .pqAuth) ?? false
    }

    static func stableDeviceId() -> String {
        if let existing = UserDefaults.standard.string(forKey: "obex_local_device_id") { return existing }
        let created = "ios-" + UUID().uuidString.prefix(8).lowercased()
        UserDefaults.standard.set(created, forKey: "obex_local_device_id")
        return created
    }

    static func load() -> PairedNode? {
        guard let data = UserDefaults.standard.data(forKey: "obex_paired_node") else { return nil }
        return try? JSONDecoder().decode(PairedNode.self, from: data)
    }

    func save() {
        if let data = try? JSONEncoder().encode(self) {
            UserDefaults.standard.set(data, forKey: "obex_paired_node")
        }
    }

    static func clear() {
        UserDefaults.standard.removeObject(forKey: "obex_paired_node")
        SecureEnclaveSigner().clearDeviceMacKey()
    }
}

struct PairingInvite {
    let host: String
    let spkiPinHex: String
    let token: String

    static func parse(_ raw: String) throws -> PairingInvite {
        guard let comps = URLComponents(string: raw.trimmingCharacters(in: .whitespacesAndNewlines)),
              comps.scheme?.lowercased() == "obex",
              comps.host?.lowercased() == "pair",
              let items = comps.queryItems else {
            throw NSError(domain: "obex", code: 1, userInfo: [NSLocalizedDescriptionKey: "Invalid obex://pair URI"])
        }
        let dict = Dictionary(
            items.compactMap { i in i.value.map { (i.name, $0) } },
            uniquingKeysWith: { first, _ in first }
        )
        guard let hostRaw = dict["host"]?.trimmingCharacters(in: .whitespacesAndNewlines),
              let pinRaw = dict["pin"]?.trimmingCharacters(in: .whitespacesAndNewlines),
              let token = dict["token"]?.trimmingCharacters(in: .whitespacesAndNewlines),
              !hostRaw.isEmpty, !pinRaw.isEmpty, !token.isEmpty else {
            throw NSError(domain: "obex", code: 2, userInfo: [NSLocalizedDescriptionKey: "Incomplete pairing URI"])
        }
        let normalizedHost = try validateHostPort(hostRaw)
        let pin = (pinRaw.hasPrefix("sha256:") ? String(pinRaw.dropFirst(7)) : pinRaw).lowercased()
        guard pin.count == 64, pin.allSatisfy({ $0.isHexDigit }) else {
            throw NSError(domain: "obex", code: 6, userInfo: [NSLocalizedDescriptionKey: "Invalid SPKI pin format"])
        }
        return PairingInvite(host: normalizedHost, spkiPinHex: pin, token: token)
    }

    private static func validateHostPort(_ raw: String) throws -> String {
        let allowed = CharacterSet(charactersIn: "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789.-:[]")
        guard !raw.isEmpty, raw.unicodeScalars.allSatisfy({ allowed.contains($0) }) else {
            throw NSError(domain: "obex", code: 5, userInfo: [NSLocalizedDescriptionKey: "Invalid host in pairing URI"])
        }
        guard let parsed = URLComponents(string: "https://\(raw)"),
              parsed.user == nil,
              parsed.password == nil,
              parsed.path.isEmpty,
              parsed.query == nil,
              parsed.fragment == nil,
              let h = parsed.host, !h.isEmpty,
              let port = parsed.port, (1...65535).contains(port) else {
            throw NSError(domain: "obex", code: 5, userInfo: [NSLocalizedDescriptionKey: "Pairing host must be host:port"])
        }
        let hostPart = h.contains(":") && !h.hasPrefix("[") ? "[\(h)]" : h
        return "\(hostPart):\(port)"
    }
}

actor NonceBox {
    private var next: String?
    func set(_ value: String?) {
        if SecureEnclaveSigner.isValidNonce(value) { next = value }
    }
    func take() -> String? {
        defer { next = nil }
        return next
    }
}

final class ObexClient {
    private let host: String
    private let spkiPinHex: String
    private let pqAuth: Bool
    private let signer = SecureEnclaveSigner()
    private let nonceBox = NonceBox()
    private let streamLock = NSLock()
    private var currentStreamState: StreamAttemptState?

    init(host: String, spkiPinHex: String, pqAuth: Bool = false) {
        self.host = host
        self.spkiPinHex = spkiPinHex.lowercased()
        self.pqAuth = pqAuth
    }

    func close() {
        streamLock.lock()
        let active = currentStreamState
        currentStreamState = nil
        streamLock.unlock()
        active?.closeAndFinish(fatal: false, message: "closed")
    }

    func completePairing(token: String, deviceId: String, deviceName: String) async throws -> [String: Any] {
        let pubPem = try signer.ensurePublicKeyPEM()
        let macKey = SecureEnclaveSigner.deriveDeviceMacKey(token: token, deviceId: deviceId)
        let fullURL = "https://\(host)/api/v1/pair/complete"
        let pin = spkiPinHex
        let res: PinnedNodeHTTPResponse = try await withCheckedThrowingContinuation { cont in
            DispatchQueue.global(qos: .userInitiated).async {
                do {
                    let r = try ObexCoreBridge.pinnedNodePairComplete(
                        url: fullURL,
                        spkiPinHex: pin,
                        token: token,
                        deviceId: deviceId,
                        name: deviceName,
                        alg: "ES256+HS256",
                        publicPem: pubPem,
                        timeoutMs: 15_000
                    )
                    cont.resume(returning: r)
                } catch {
                    cont.resume(throwing: error)
                }
            }
        }
        try checkHTTPStatus(res)
        guard SecureEnclaveSigner.verifyPairAck(
            macKey: macKey,
            deviceId: deviceId,
            nextNonce: res.nextNonce,
            tlsEkm: res.tlsEkm,
            actualB64: res.serverMac
        ) else {
            throw NSError(domain: "obex", code: 7, userInfo: [NSLocalizedDescriptionKey: "Server pairing MAC verification failed"])
        }
        await nonceBox.set(res.nextNonce)
        try signer.saveDeviceMacKey(macKey, deviceId: deviceId)
        return parseJSONObject(res.body)
    }

    func signedGet(action: String, path: String, deviceId: String) async throws -> [String: Any] {
        try await signedRequest(method: "GET", action: action, path: path, body: nil, deviceId: deviceId, timeoutMs: 15_000)
    }

    func fetchPlaybooks(deviceId: String) async throws -> [[String: Any]] {
        let res = try await signedGet(action: "playbooks", path: "/api/v1/playbooks", deviceId: deviceId)
        return res["playbooks"] as? [[String: Any]] ?? []
    }

    func approvePlaybook(id: String, sha256: String, deviceId: String) async throws {
        _ = try await signedPost(
            action: "playbook_approve",
            path: "/api/v1/playbooks/approve",
            jsonObject: ["id": id, "sha256": sha256],
            deviceId: deviceId
        )
    }

    func sendClipboard(text: String, deviceId: String) async throws -> Bool {
        let res = try await signedPost(action: "clipboard", path: "/api/v1/clipboard", jsonObject: ["text": text], deviceId: deviceId)
        return res["copiedToHost"] as? Bool ?? false
    }

    func buildAgentBrief(deviceId: String) async throws -> (String, Bool) {
        let res = try await signedPost(action: "prompt", path: "/api/v1/prompt", jsonObject: [:], deviceId: deviceId)
        return (res["text"] as? String ?? "", res["copiedToHost"] as? Bool ?? false)
    }

    func rescanNode(deviceId: String) async throws -> Int {
        let res = try await signedPost(action: "scan", path: "/api/v1/scan", jsonObject: ["auto": true], deviceId: deviceId, timeoutMs: 60_000)
        return res["total"] as? Int ?? 0
    }

    func revokeDevice(deviceId: String) async throws {
        _ = try await signedPost(action: "device_revoke", path: "/api/v1/devices/revoke", jsonObject: ["deviceId": deviceId], deviceId: deviceId)
    }

    func cancelJob(jobId: String, deviceId: String) async throws {
        let encoded = jobId.addingPercentEncoding(withAllowedCharacters: .urlPathAllowed) ?? jobId
        _ = try await signedPost(action: "job_cancel", path: "/api/v1/jobs/\(encoded)/cancel", jsonObject: [:], deviceId: deviceId)
    }

    func signedPost(action: String, path: String, jsonObject: [String: Any], deviceId: String, timeoutMs: Int = 15_000) async throws -> [String: Any] {
        let bodyData = try JSONSerialization.data(withJSONObject: jsonObject)
        let bodyStr = String(data: bodyData, encoding: .utf8) ?? "{}"
        return try await signedRequest(method: "POST", action: action, path: path, body: bodyStr, deviceId: deviceId, timeoutMs: timeoutMs)
    }

    func streamEvents(
        deviceId: String,
        onEvent: @escaping (String, [String: Any]) -> Void,
        onStatus: @escaping (Bool, String) -> Void
    ) async {
        var lastID = "0"
        var backoffNs: UInt64 = 200_000_000
        while !Task.isCancelled {
            let attempt = StreamAttemptState(initialLastEventId: lastID)
            streamLock.lock()
            currentStreamState = attempt
            streamLock.unlock()
            do {
                let macKey = try requireMacKey(deviceId: deviceId)
                let nonce = try await fetchNonce()
                let sig = try signer.signCommand(action: "stream", nonce: nonce, body: Data())
                var headers: [String: String] = [
                    "Accept": "text/event-stream",
                    "Cache-Control": "no-cache",
                    "Last-Event-ID": lastID,
                    "X-Obex-Device": deviceId,
                    "X-Obex-Nonce": nonce,
                    "X-Obex-Signature": sig,
                ]
                if let macKey {
                    headers["X-Obex-Mac"] = SecureEnclaveSigner.macCommand(macKey: macKey, action: "stream", nonce: nonce, body: Data())
                }

                let (fatal, errMsg): (Bool, String) = await withTaskCancellationHandler {
                    await withCheckedContinuation { cont in
                        guard attempt.setContinuation(cont) else { return }
                        do {
                            let handle = try ObexCoreBridge.startPinnedNodeStream(
                                url: "https://\(host)/api/v1/stream",
                                spkiPinHex: spkiPinHex,
                                headers: headers,
                                onConnected: { serverMac, tlsEkm in
                                    if let macKey, !SecureEnclaveSigner.verifyStreamAck(macKey: macKey, nonce: nonce, tlsEkm: tlsEkm, actualB64: serverMac) {
                                        attempt.markRejected()
                                        attempt.closeAndFinish(fatal: true, message: "Server stream MAC verification failed — re-pair node")
                                        return false
                                    }
                                    attempt.markConnected()
                                    Task { @MainActor in onStatus(true, "LIVE") }
                                    return true
                                },
                                onEvent: { id, evType, evData in
                                    if attempt.isRejected() { return }
                                    attempt.updateLastEventId(id)
                                    guard let raw = evData.data(using: .utf8),
                                          let env = try? JSONSerialization.jsonObject(with: raw) as? [String: Any],
                                          let payload = env["data"] as? [String: Any] else {
                                        return
                                    }
                                    let t = evType.isEmpty ? (env["type"] as? String ?? "") : evType
                                    if t == "nonce_ready" {
                                        let nextNonce = payload["nonce"] as? String
                                        Task { await self.nonceBox.set(nextNonce) }
                                    } else if !t.isEmpty {
                                        Task { @MainActor in onEvent(t, payload) }
                                    }
                                },
                                onError: { fatal, message in
                                    attempt.closeAndFinish(fatal: fatal, message: message)
                                }
                            )
                            attempt.setHandle(handle)
                        } catch {
                            attempt.closeAndFinish(fatal: true, message: error.localizedDescription)
                        }
                    }
                } onCancel: {
                    attempt.closeAndFinish(fatal: false, message: "cancelled")
                }

                lastID = attempt.currentLastEventId()
                if attempt.wasConnected() {
                    backoffNs = 200_000_000
                }
                if Task.isCancelled { return }
                if fatal || isFatalStreamMessage(errMsg) {
                    await MainActor.run { onStatus(false, errMsg.isEmpty ? "Auth / TLS failed — re-pair node" : errMsg) }
                    return
                }
                await MainActor.run { onStatus(false, "Reconnecting") }
                try? await Task.sleep(nanoseconds: backoffNs)
                backoffNs = min(backoffNs * 2, 3_000_000_000)
            } catch {
                if Task.isCancelled { return }
                let msg = error.localizedDescription
                if isFatalStreamMessage(msg) {
                    await MainActor.run { onStatus(false, msg) }
                    return
                }
                await MainActor.run { onStatus(false, "Reconnecting") }
                try? await Task.sleep(nanoseconds: backoffNs)
                backoffNs = min(backoffNs * 2, 3_000_000_000)
            }
        }
    }

    private func requireMacKey(deviceId: String) throws -> Data? {
        let key = signer.loadDeviceMacKey(deviceId: deviceId)
        if pqAuth && key == nil {
            throw NSError(domain: "obex", code: 9, userInfo: [NSLocalizedDescriptionKey: "Device MAC key missing — re-pair node"])
        }
        return key
    }

    private func signedRequest(
        method: String,
        action: String,
        path: String,
        body: String?,
        deviceId: String,
        timeoutMs: Int
    ) async throws -> [String: Any] {
        let macKey = try requireMacKey(deviceId: deviceId)
        let bodyData = body.map { Data($0.utf8) } ?? Data()

        func execute(nonce: String) async throws -> [String: Any] {
            let sig = try signer.signCommand(action: action, nonce: nonce, body: bodyData)
            var headers: [String: String] = [
                "X-Obex-Device": deviceId,
                "X-Obex-Nonce": nonce,
                "X-Obex-Signature": sig,
            ]
            if let macKey {
                headers["X-Obex-Mac"] = SecureEnclaveSigner.macCommand(macKey: macKey, action: action, nonce: nonce, body: bodyData)
            }
            let res = try await rawRequest(method: method, path: path, body: body, headers: headers, timeoutMs: timeoutMs)
            if let macKey, !SecureEnclaveSigner.verifyServerMac(
                macKey: macKey,
                status: res.status,
                action: action,
                nonce: nonce,
                nextNonce: res.nextNonce,
                body: Data(res.body.utf8),
                tlsEkm: res.tlsEkm,
                actualB64: res.serverMac
            ) {
                throw NSError(domain: "obex", code: 8, userInfo: [NSLocalizedDescriptionKey: "Server response MAC verification failed"])
            }
            await nonceBox.set(res.nextNonce)
            return parseJSONObject(res.body)
        }

        do {
            return try await execute(nonce: try await takeOrFetchNonce())
        } catch {
            if error.localizedDescription.lowercased().contains("nonce") {
                return try await execute(nonce: try await fetchNonce())
            }
            throw error
        }
    }

    private func takeOrFetchNonce() async throws -> String {
        if let cached = await nonceBox.take() { return cached }
        return try await fetchNonce()
    }

    private func fetchNonce() async throws -> String {
        let res = try await rawRequest(method: "POST", path: "/api/v1/auth/challenge", body: "", headers: [:])
        let obj = parseJSONObject(res.body)
        guard let nonce = obj["nonce"] as? String, SecureEnclaveSigner.isValidNonce(nonce) else {
            throw NSError(domain: "obex", code: 3, userInfo: [NSLocalizedDescriptionKey: "Invalid challenge nonce"])
        }
        return nonce
    }

    private func checkHTTPStatus(_ res: PinnedNodeHTTPResponse) throws {
        if !(200...299).contains(res.status) {
            let errObj = parseJSONObject(res.body)
            let errMsg = (errObj["error"] as? String) ?? "Request failed (\(res.status))"
            throw NSError(domain: "obex", code: res.status, userInfo: [NSLocalizedDescriptionKey: errMsg])
        }
    }

    private func rawRequest(
        method: String,
        path: String,
        body: String?,
        headers: [String: String],
        timeoutMs: Int = 15_000
    ) async throws -> PinnedNodeHTTPResponse {
        var hdrs = headers
        hdrs["Accept"] = "application/json"
        if body != nil {
            hdrs["Content-Type"] = "application/json"
        }
        let fullURL = "https://\(host)\(path)"
        let pin = spkiPinHex
        let bodyStr = body ?? ""
        let res: PinnedNodeHTTPResponse = try await withCheckedThrowingContinuation { cont in
            DispatchQueue.global(qos: .userInitiated).async {
                do {
                    let r = try ObexCoreBridge.pinnedNodeRequest(
                        method: method,
                        url: fullURL,
                        spkiPinHex: pin,
                        headers: hdrs,
                        body: bodyStr,
                        timeoutMs: timeoutMs
                    )
                    cont.resume(returning: r)
                } catch {
                    cont.resume(throwing: error)
                }
            }
        }
        try checkHTTPStatus(res)
        return res
    }

    private func parseJSONObject(_ raw: String) -> [String: Any] {
        guard let data = raw.data(using: .utf8),
              let obj = try? JSONSerialization.jsonObject(with: data) as? [String: Any] else {
            return [:]
        }
        return obj
    }

    private func isFatalStreamMessage(_ msg: String) -> Bool {
        let m = msg.lowercased()
        if m.contains("http 401") && m.contains("nonce") {
            return false
        }
        return m.contains("spki pin") ||
            m.contains("x25519mlkem768 required") ||
            m.contains("http 401") ||
            m.contains("http 403") ||
            m.contains("unknown device") ||
            m.contains("mac verification failed") ||
            m.contains("mac key missing") ||
            m.contains("pq device auth required")
    }
}
