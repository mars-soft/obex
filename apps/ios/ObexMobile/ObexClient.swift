import Foundation
import Security

struct PairedNode: Codable {
    let host: String
    let spkiPinHex: String
    let deviceId: String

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

final class PinnedSessionDelegate: NSObject, URLSessionDelegate {
    private let expectedPinHex: String
    private let lock = NSLock()
    private var _pinFailed = false

    var pinFailed: Bool {
        lock.lock()
        defer { lock.unlock() }
        return _pinFailed
    }

    init(expectedPinHex: String) {
        self.expectedPinHex = expectedPinHex.lowercased()
    }

    func urlSession(
        _ session: URLSession,
        didReceive challenge: URLAuthenticationChallenge,
        completionHandler: @escaping (URLSession.AuthChallengeDisposition, URLCredential?) -> Void
    ) {
        guard challenge.protectionSpace.authenticationMethod == NSURLAuthenticationMethodServerTrust else {
            completionHandler(.cancelAuthenticationChallenge, nil)
            return
        }
        guard let trust = challenge.protectionSpace.serverTrust,
              let chain = SecTrustCopyCertificateChain(trust) as? [SecCertificate],
              let leaf = chain.first,
              let pubKey = SecCertificateCopyKey(leaf),
              let rawX963 = SecKeyCopyExternalRepresentation(pubKey, nil) as Data? else {
            lock.lock()
            _pinFailed = true
            lock.unlock()
            completionHandler(.cancelAuthenticationChallenge, nil)
            return
        }
        var spki = SecureEnclaveSigner.p256SPKIHeader
        spki.append(rawX963)
        let actualPin = SecureEnclaveSigner.sha256Hex(spki).lowercased()
        if actualPin == expectedPinHex {
            completionHandler(.useCredential, URLCredential(trust: trust))
        } else {
            lock.lock()
            _pinFailed = true
            lock.unlock()
            completionHandler(.cancelAuthenticationChallenge, nil)
        }
    }
}

actor NonceBox {
    private var next: String?
    func set(_ value: String?) {
        if let value, !value.isEmpty { next = value }
    }
    func take() -> String? {
        defer { next = nil }
        return next
    }
}

final class ObexClient {
    private let host: String
    private let session: URLSession
    private let pinDelegate: PinnedSessionDelegate
    private let signer = SecureEnclaveSigner()
    private let nonceBox = NonceBox()

    init(host: String, spkiPinHex: String) {
        self.host = host
        let cfg = URLSessionConfiguration.ephemeral
        cfg.tlsMinimumSupportedProtocolVersion = .TLSv13
        cfg.timeoutIntervalForRequest = 60
        cfg.httpMaximumConnectionsPerHost = 4
        let delegate = PinnedSessionDelegate(expectedPinHex: spkiPinHex)
        self.pinDelegate = delegate
        self.session = URLSession(configuration: cfg, delegate: delegate, delegateQueue: nil)
    }

    func close() {
        session.invalidateAndCancel()
    }

    func completePairing(token: String, deviceId: String, deviceName: String) async throws -> [String: Any] {
        let pubPem = try signer.ensurePublicKeyPEM()
        let payload: [String: Any] = [
            "token": token,
            "deviceId": deviceId,
            "name": deviceName,
            "alg": "ES256",
            "publicPem": pubPem,
        ]
        let body = try JSONSerialization.data(withJSONObject: payload)
        return try await request(method: "POST", path: "/api/v1/pair/complete", body: body, headers: [:])
    }

    func signedGet(action: String, path: String, deviceId: String) async throws -> [String: Any] {
        let nonce = try await takeOrFetchNonce()
        let sig = try signer.signCommand(action: action, nonce: nonce, body: Data())
        do {
            return try await request(method: "GET", path: path, body: nil, headers: [
                "X-Obex-Device": deviceId,
                "X-Obex-Nonce": nonce,
                "X-Obex-Signature": sig,
            ])
        } catch {
            if error.localizedDescription.lowercased().contains("nonce") {
                let fresh = try await fetchNonce()
                let retrySig = try signer.signCommand(action: action, nonce: fresh, body: Data())
                return try await request(method: "GET", path: path, body: nil, headers: [
                    "X-Obex-Device": deviceId,
                    "X-Obex-Nonce": fresh,
                    "X-Obex-Signature": retrySig,
                ])
            }
            throw error
        }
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
        let res = try await signedPost(action: "scan", path: "/api/v1/scan", jsonObject: ["auto": true], deviceId: deviceId)
        return res["total"] as? Int ?? 0
    }

    func revokeDevice(deviceId: String) async throws {
        _ = try await signedPost(action: "device_revoke", path: "/api/v1/devices/revoke", jsonObject: ["deviceId": deviceId], deviceId: deviceId)
    }

    func cancelJob(jobId: String, deviceId: String) async throws {
        let encoded = jobId.addingPercentEncoding(withAllowedCharacters: .urlPathAllowed) ?? jobId
        _ = try await signedPost(action: "job_cancel", path: "/api/v1/jobs/\(encoded)/cancel", jsonObject: [:], deviceId: deviceId)
    }

    func signedPost(action: String, path: String, jsonObject: [String: Any], deviceId: String) async throws -> [String: Any] {
        let body = try JSONSerialization.data(withJSONObject: jsonObject)
        let nonce = try await takeOrFetchNonce()
        let sig = try signer.signCommand(action: action, nonce: nonce, body: body)
        do {
            return try await request(method: "POST", path: path, body: body, headers: [
                "X-Obex-Device": deviceId,
                "X-Obex-Nonce": nonce,
                "X-Obex-Signature": sig,
            ])
        } catch {
            if error.localizedDescription.lowercased().contains("nonce") {
                let fresh = try await fetchNonce()
                let retrySig = try signer.signCommand(action: action, nonce: fresh, body: body)
                return try await request(method: "POST", path: path, body: body, headers: [
                    "X-Obex-Device": deviceId,
                    "X-Obex-Nonce": fresh,
                    "X-Obex-Signature": retrySig,
                ])
            }
            throw error
        }
    }

    func streamEvents(
        deviceId: String,
        onEvent: @escaping (String, [String: Any]) -> Void,
        onStatus: @escaping (Bool, String) -> Void
    ) async {
        var lastID = "0"
        var backoffNs: UInt64 = 200_000_000
        while !Task.isCancelled {
            do {
                let nonce = try await fetchNonce()
                let sig = try signer.signCommand(action: "stream", nonce: nonce, body: Data())
                guard let url = URL(string: "https://\(host)/api/v1/stream") else { return }
                var req = URLRequest(url: url)
                req.setValue("text/event-stream", forHTTPHeaderField: "Accept")
                req.setValue(lastID, forHTTPHeaderField: "Last-Event-ID")
                req.setValue(deviceId, forHTTPHeaderField: "X-Obex-Device")
                req.setValue(nonce, forHTTPHeaderField: "X-Obex-Nonce")
                req.setValue(sig, forHTTPHeaderField: "X-Obex-Signature")

                let (bytes, resp) = try await session.bytes(for: req)
                if let http = resp as? HTTPURLResponse, !(200...299).contains(http.statusCode) {
                    throw NSError(domain: "obex", code: http.statusCode, userInfo: nil)
                }
                backoffNs = 200_000_000
                await MainActor.run { onStatus(true, "LIVE") }

                var evType = ""
                var evData = ""
                var lineBuf = Data()
                for try await byte in bytes {
                    if byte == 0x0A {
                        if lineBuf.last == 0x0D {
                            lineBuf.removeLast()
                        }
                        let line = String(data: lineBuf, encoding: .utf8) ?? ""
                        lineBuf.removeAll(keepingCapacity: true)
                        if line.hasPrefix("id:") {
                            let idVal = String(line.dropFirst(3)).trimmingCharacters(in: .whitespaces)
                            if !idVal.isEmpty { lastID = idVal }
                        } else if line.hasPrefix("event:") {
                            evType = String(line.dropFirst(6)).trimmingCharacters(in: .whitespaces)
                        } else if line.hasPrefix("data:") {
                            let part = String(line.dropFirst(5)).trimmingCharacters(in: .whitespaces)
                            evData = evData.isEmpty ? part : "\(evData)\n\(part)"
                        } else if line.isEmpty {
                            if !evData.isEmpty,
                               let raw = evData.data(using: .utf8),
                               let env = try? JSONSerialization.jsonObject(with: raw) as? [String: Any],
                               let payload = env["data"] as? [String: Any] {
                                let t = evType.isEmpty ? (env["type"] as? String ?? "") : evType
                                if t == "nonce_ready" {
                                    await nonceBox.set(payload["nonce"] as? String)
                                } else if !t.isEmpty {
                                    await MainActor.run { onEvent(t, payload) }
                                }
                            }
                            evType = ""
                            evData = ""
                        }
                    } else {
                        if lineBuf.count >= 8 * 1024 * 1024 {
                            throw NSError(domain: "obex", code: 5, userInfo: [NSLocalizedDescriptionKey: "SSE event exceeds size limit"])
                        }
                        lineBuf.append(byte)
                    }
                }
            } catch {
                if Task.isCancelled { return }
                if pinDelegate.pinFailed {
                    await MainActor.run { onStatus(false, "TLS pin mismatch — re-pair node") }
                    return
                }
                let nsErr = error as NSError
                if nsErr.domain == "obex" && (nsErr.code == 401 || nsErr.code == 403) {
                    await MainActor.run { onStatus(false, "Unauthorized (\(nsErr.code)) — re-pair node") }
                    return
                }
                if nsErr.domain == NSURLErrorDomain && nsErr.code == NSURLErrorCancelled {
                    return
                }
                await MainActor.run { onStatus(false, "Reconnecting") }
                try? await Task.sleep(nanoseconds: backoffNs)
                backoffNs = min(backoffNs * 2, 3_000_000_000)
            }
        }
    }

    private func takeOrFetchNonce() async throws -> String {
        if let cached = await nonceBox.take() { return cached }
        return try await fetchNonce()
    }

    private func fetchNonce() async throws -> String {
        let res = try await request(method: "POST", path: "/api/v1/auth/challenge", body: Data(), headers: [:])
        guard let nonce = res["nonce"] as? String else {
            throw NSError(domain: "obex", code: 3, userInfo: [NSLocalizedDescriptionKey: "Missing challenge nonce"])
        }
        return nonce
    }

    private func request(method: String, path: String, body: Data?, headers: [String: String]) async throws -> [String: Any] {
        guard let url = URL(string: "https://\(host)\(path)") else {
            throw NSError(domain: "obex", code: 4, userInfo: [NSLocalizedDescriptionKey: "Invalid host URL"])
        }
        var req = URLRequest(url: url)
        req.httpMethod = method
        req.setValue("application/json", forHTTPHeaderField: "Accept")
        for (k, v) in headers { req.setValue(v, forHTTPHeaderField: k) }
        if let body {
            req.httpBody = body
            req.setValue("application/json", forHTTPHeaderField: "Content-Type")
        }
        let (data, response) = try await session.data(for: req)
        if let http = response as? HTTPURLResponse {
            if let next = http.value(forHTTPHeaderField: "X-Obex-Next-Nonce") {
                await nonceBox.set(next)
            }
            if !(200...299).contains(http.statusCode) {
                let errMsg = (try? JSONSerialization.jsonObject(with: data) as? [String: Any])?["error"] as? String
                    ?? "Request failed (\(http.statusCode))"
                throw NSError(domain: "obex", code: http.statusCode, userInfo: [NSLocalizedDescriptionKey: errMsg])
            }
        }
        return (try JSONSerialization.jsonObject(with: data) as? [String: Any]) ?? [:]
    }
}
