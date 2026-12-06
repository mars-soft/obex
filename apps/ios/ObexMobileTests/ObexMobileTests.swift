import XCTest
@testable import ObexMobile

final class ObexMobileTests: XCTestCase {
    private let validPin = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"

    func testPairingInviteParsesValidAndDuplicateQueryKeys() throws {
        let v4 = try PairingInvite.parse("obex://pair?host=127.0.0.1:19443&pin=sha256:\(validPin)&token=tok1")
        XCTAssertEqual(v4.host, "127.0.0.1:19443")
        XCTAssertEqual(v4.spkiPinHex, validPin)
        XCTAssertEqual(v4.token, "tok1")

        let v6 = try PairingInvite.parse("obex://pair?host=%5B::1%5D:9443&pin=\(validPin)&token=tok2")
        XCTAssertEqual(v6.host, "[::1]:9443")

        let dup = try PairingInvite.parse("obex://pair?host=first.example:9443&host=second.example:9443&pin=sha256:\(validPin)&token=tok3")
        XCTAssertEqual(dup.host, "first.example:9443")
    }

    func testPairingInviteRejectsSpoofedHostsAndInvalidPins() {
        let badURIs = [
            "obex://pair?host=127.0.0.1:19443@evil.example:9443&pin=sha256:\(validPin)&token=t",
            "obex://pair?host=127.0.0.1:19443%40evil.example:9443&pin=sha256:\(validPin)&token=t",
            "obex://pair?host=evil.example:9443/path&pin=sha256:\(validPin)&token=t",
            "obex://pair?host=evil.example&pin=sha256:\(validPin)&token=t",
            "obex://pair?host=evil.example:70000&pin=sha256:\(validPin)&token=t",
            "obex://pair?host=evil.example:9443&pin=sha256:short&token=t",
            "obex://pair?host=evil.example:9443&pin=sha256:\(String(repeating: "g", count: 64))&token=t",
            "https://pair?host=evil.example:9443&pin=sha256:\(validPin)&token=t",
        ]
        for raw in badURIs {
            XCTAssertThrowsError(try PairingInvite.parse(raw), "expected reject for \(raw)")
        }
    }

    func testInventoryParserHandlesAutoAndNonStringMetadata() {
        let state: [String: Any] = [
            "assets": [
                [
                    "id": "kr-1",
                    "name": "api-jwt",
                    "scope": "repo:billing",
                    "location": "billing/api-jwt.obex-keyring.json",
                    "currentAlg": "RS256",
                    "connector": "keyring-file",
                    "metadata": [
                        "kind": "key",
                        "rotation": "auto",
                        "label": "api-jwt",
                        "retirePolicy": "ttl",
                        "graceSeconds": "3600",
                        "count": 2,
                    ],
                ],
                [
                    "id": "kr-2",
                    "name": "session-aead",
                    "scope": "repo:billing",
                    "location": "billing/session.obex-keyring.json",
                    "currentAlg": "aes-256-gcm",
                    "connector": "keyring-file",
                    "metadata": [
                        "kind": "key",
                        "rotation": "auto",
                        "label": "session-aead",
                    ],
                ],
            ],
            "plan": [
                "byAsset": [
                    "kr-1": ["targetAlg": "HS256", "automated": true],
                ],
                "targetAlgs": [
                    "kr-1": ["HS256", "EdDSA", "ES384", "ML-DSA-65", "ML-DSA-87"],
                    "kr-2": ["aes-256-gcm", "chacha20-poly1305", "xchacha20-poly1305"],
                ],
            ],
        ]
        let items = InventoryParser.parse(state: state)
        XCTAssertEqual(items.count, 2)
        XCTAssertTrue(items[0].needsAction)
        XCTAssertTrue(items[0].canAutoRotate)
        XCTAssertEqual(items[0].targetAlg, "HS256")
        XCTAssertEqual(items[0].targetAlgs, ["HS256", "EdDSA", "ES384", "ML-DSA-65", "ML-DSA-87"])
        XCTAssertEqual(items[0].retirePolicy, "ttl")
        XCTAssertEqual(items[0].graceSeconds, 3600)
        XCTAssertFalse(items[1].needsAction)
        XCTAssertTrue(items[1].canAutoRotate)
        XCTAssertEqual(items[1].targetAlgs, ["aes-256-gcm", "chacha20-poly1305", "xchacha20-poly1305"])
        XCTAssertEqual(ObexTheme.formatAlg("ES384"), "ECDSA-384")
        XCTAssertEqual(ObexTheme.formatAlg("HS512"), "HMAC-512")
        XCTAssertEqual(ObexTheme.formatAlg("chacha20-poly1305"), "ChaCha20")
        XCTAssertEqual(ObexTheme.formatAlg("ML-DSA-87"), "ML-DSA-87")
    }

    func testDeviceMacDerivationAndVerificationMatchesGoVectors() throws {
        let macKey = DeviceAuthKeychain.deriveDeviceMacKey(token: "test-token-256", deviceId: "dev-1")
        XCTAssertEqual(macKey.count, 32)
        XCTAssertEqual(
            DeviceAuthKeychain.base64URLEncode(macKey),
            "x6FqXJSuiRtRhKdAaCUAGfT0wdGLWHwcbuCqlxtuyRk"
        )
        let ekm = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
        let nonce = "nonce-1234567890abcdef"
        let nextNonce = "next-1234567890abcdef"
        let body = Data("{\"profile\":\"pqc-evict-2026\"}".utf8)
        XCTAssertEqual(
            DeviceAuthKeychain.computePairProof(macKey: macKey, deviceId: "dev-1", alg: "HS256", publicPem: "", tlsEkm: ekm),
            "tXq7RCtZwBPjOiA-OrVUtD5TXn8mmwUtrzKrVxJqaKY"
        )
        XCTAssertEqual(
            DeviceAuthKeychain.macCommand(macKey: macKey, method: "POST", path: "/api/v1/profile/select", action: "profile_select", nonce: nonce, body: body),
            "GvivKKf951qW79EipgJ8mSGTQ6ujqWIzevPG9ue--Ws"
        )
        XCTAssertNotEqual(
            DeviceAuthKeychain.macCommand(macKey: macKey, method: "POST", path: "/api/v1/jobs/a/cancel", action: "job_cancel", nonce: nonce, body: Data()),
            DeviceAuthKeychain.macCommand(macKey: macKey, method: "POST", path: "/api/v1/jobs/b/cancel", action: "job_cancel", nonce: nonce, body: Data())
        )
        XCTAssertTrue(DeviceAuthKeychain.verifyPairAck(macKey: macKey, deviceId: "dev-1", nextNonce: nextNonce, tlsEkm: ekm, actualB64: "XGQzV4oXnjTFQauLDNKbcZy_to0ReW37kGSGJCuhfkM"))
        XCTAssertFalse(DeviceAuthKeychain.verifyPairAck(macKey: macKey, deviceId: "dev-2", nextNonce: nextNonce, tlsEkm: ekm, actualB64: "XGQzV4oXnjTFQauLDNKbcZy_to0ReW37kGSGJCuhfkM"))
        XCTAssertFalse(DeviceAuthKeychain.verifyPairAck(macKey: macKey, deviceId: "dev-1", nextNonce: "tampered-nonce-1234", tlsEkm: ekm, actualB64: "XGQzV4oXnjTFQauLDNKbcZy_to0ReW37kGSGJCuhfkM"))
        XCTAssertTrue(DeviceAuthKeychain.verifyStreamAck(macKey: macKey, nonce: nonce, tlsEkm: ekm, actualB64: "w04M34EAuXpofTV5yJeaQVSAQvY_Dk0NS0w0MvSlTKU"))
        XCTAssertFalse(DeviceAuthKeychain.verifyStreamAck(macKey: macKey, nonce: "nonce-2234567890abcdef", tlsEkm: ekm, actualB64: "w04M34EAuXpofTV5yJeaQVSAQvY_Dk0NS0w0MvSlTKU"))
        XCTAssertFalse(DeviceAuthKeychain.verifyStreamAck(macKey: macKey, nonce: nonce, tlsEkm: ekm, actualB64: DeviceAuthKeychain.macCommand(macKey: macKey, method: "GET", path: "/api/v1/stream", action: "stream", nonce: nonce, body: Data())))
        let resp = Data("{\"ok\":true}".utf8)
        XCTAssertTrue(DeviceAuthKeychain.verifyServerMac(macKey: macKey, status: 200, action: "profile_select", nonce: nonce, nextNonce: nextNonce, body: resp, tlsEkm: ekm, actualB64: "l8btmLqixl-EVM_7LYBBMuQhbAd4Z3QThUoTQaTzcQ0"))
        XCTAssertFalse(DeviceAuthKeychain.verifyServerMac(macKey: macKey, status: 201, action: "profile_select", nonce: nonce, nextNonce: nextNonce, body: resp, tlsEkm: ekm, actualB64: "l8btmLqixl-EVM_7LYBBMuQhbAd4Z3QThUoTQaTzcQ0"))
        XCTAssertFalse(DeviceAuthKeychain.verifyServerMac(macKey: macKey, status: 200, action: "profile_select", nonce: nonce, nextNonce: "tampered-next-1234", body: resp, tlsEkm: ekm, actualB64: "l8btmLqixl-EVM_7LYBBMuQhbAd4Z3QThUoTQaTzcQ0"))
        XCTAssertFalse(DeviceAuthKeychain.verifyServerMac(macKey: macKey, status: 200, action: "profile_select", nonce: nonce, nextNonce: nextNonce, body: Data("{\"ok\":false}".utf8), tlsEkm: ekm, actualB64: "l8btmLqixl-EVM_7LYBBMuQhbAd4Z3QThUoTQaTzcQ0"))
        XCTAssertEqual(ObexTheme.profileDisplayName("pq-hybrid-2026"), "Normal")
        XCTAssertEqual(ObexTheme.profileDisplayName("rsa-evict-2026"), "Replace RSA")
        XCTAssertEqual(ObexTheme.profileDisplayName("pqc-evict-2026"), "Quantum-ready")
        XCTAssertEqual(ObexTheme.profileDisplayName("symmetric-lockdown"), "Emergency lockdown")
        XCTAssertTrue(InventoryParser.isRsaAlg("RS256"))
        XCTAssertTrue(InventoryParser.isPublicKeyAlg("ES256"))
        XCTAssertTrue(InventoryParser.isPublicKeyAlg("ECDSA-P256"))
        XCTAssertTrue(InventoryParser.isPublicKeyAlg("age-x25519"))
        XCTAssertFalse(InventoryParser.isPublicKeyAlg("age-x25519-pq"))
        XCTAssertFalse(InventoryParser.isPublicKeyAlg("x25519mlkem768"))
        XCTAssertFalse(InventoryParser.isPublicKeyAlg("secp256r1mlkem768"))
        XCTAssertFalse(InventoryParser.isPublicKeyAlg("HS256"))
        XCTAssertEqual(ObexTheme.formatAlg("age-x25519"), "Age-X25519")
        XCTAssertEqual(ObexTheme.formatAlg("age-x25519-pq"), "Age-PQ")
        XCTAssertEqual(ObexTheme.formatAlg("ECDSA-P256"), "ECDSA P-256")
        XCTAssertEqual(ObexTheme.formatAlg("sha1"), "SHA-1")

        XCTAssertTrue(DeviceAuthKeychain.isValidNonce("nonce-1234567890_ABCDEF"))
        XCTAssertFalse(DeviceAuthKeychain.isValidNonce(nil))
        XCTAssertFalse(DeviceAuthKeychain.isValidNonce("short-nonce"))
        XCTAssertFalse(DeviceAuthKeychain.isValidNonce("bad:nonce-1234567890"))
        XCTAssertFalse(DeviceAuthKeychain.isValidNonce(String(repeating: "a", count: 129)))

        let legacyJSON = Data("{\"host\":\"127.0.0.1:9443\",\"spkiPinHex\":\"\(validPin)\",\"deviceId\":\"ios-old\"}".utf8)
        let decodedLegacy = try JSONDecoder().decode(PairedNode.self, from: legacyJSON)
        XCTAssertFalse(decodedLegacy.isCurrentAuthVersion)
        let freshNode = PairedNode(host: "127.0.0.1:9443", spkiPinHex: validPin, deviceId: "ios-new")
        XCTAssertTrue(freshNode.isCurrentAuthVersion)
    }

    func testStreamAttemptStateCloseBeforeContinuationDoesNotDeadlock() async {
        let attempt = StreamAttemptState(initialLastEventId: "0")
        attempt.closeAndFinish(fatal: true, message: "early cancel")
        let result: (Bool, String) = await withCheckedContinuation { cont in
            let started = attempt.setContinuation(cont)
            XCTAssertFalse(started)
        }
        XCTAssertTrue(result.0)
        XCTAssertEqual(result.1, "early cancel")
    }
}
