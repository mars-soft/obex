import CryptoKit
import Foundation
import Security

enum ObexCryptoError: Error, LocalizedError {
    case keychainFailed(OSStatus)

    var errorDescription: String? {
        switch self {
        case .keychainFailed(let s): return "Keychain storage failed (\(s))"
        }
    }
}

final class DeviceAuthKeychain {
    private let macService = "dev.obex.mobile.device.mac.v1"

    func saveDeviceMacKey(_ key: Data, deviceId: String) throws {
        clearDeviceMacKey()
        let addQuery: [String: Any] = [
            kSecClass as String: kSecClassGenericPassword,
            kSecAttrService as String: macService,
            kSecAttrAccount as String: deviceId,
            kSecAttrAccessible as String: kSecAttrAccessibleWhenUnlockedThisDeviceOnly,
            kSecValueData as String: key,
        ]
        let status = SecItemAdd(addQuery as CFDictionary, nil)
        guard status == errSecSuccess else {
            throw ObexCryptoError.keychainFailed(status)
        }
    }

    func loadDeviceMacKey(deviceId: String) -> Data? {
        let query: [String: Any] = [
            kSecClass as String: kSecClassGenericPassword,
            kSecAttrService as String: macService,
            kSecAttrAccount as String: deviceId,
            kSecReturnData as String: true,
            kSecMatchLimit as String: kSecMatchLimitOne,
        ]
        var item: CFTypeRef?
        let status = SecItemCopyMatching(query as CFDictionary, &item)
        guard status == errSecSuccess, let data = item as? Data, data.count == 32 else {
            return nil
        }
        return data
    }

    func clearDeviceMacKey() {
        let query: [String: Any] = [
            kSecClass as String: kSecClassGenericPassword,
            kSecAttrService as String: macService,
        ]
        SecItemDelete(query as CFDictionary)
    }

    static func isValidNonce(_ nonce: String?) -> Bool {
        guard let nonce, (16...128).contains(nonce.count) else { return false }
        return nonce.unicodeScalars.allSatisfy { s in
            (s.value >= 0x30 && s.value <= 0x39) ||
                (s.value >= 0x41 && s.value <= 0x5A) ||
                (s.value >= 0x61 && s.value <= 0x7A) ||
                s.value == 0x2D ||
                s.value == 0x5F
        }
    }

    static func deriveDeviceMacKey(token: String, deviceId: String) -> Data {
        let key = SymmetricKey(data: Data(token.utf8))
        let tag = HMAC<SHA256>.authenticationCode(for: Data("obex-device-mac-v1:\(deviceId)".utf8), using: key)
        return Data(tag)
    }

    static func computePairProof(macKey: Data, deviceId: String, alg: String, publicPem: String, tlsEkm: String) -> String {
        let pubHash = sha256Hex(Data(publicPem.utf8))
        let payload = Data("c2s-pair:\(deviceId):\(alg):\(pubHash):\(tlsEkm)".utf8)
        let tag = HMAC<SHA256>.authenticationCode(for: payload, using: SymmetricKey(data: macKey))
        return base64URLEncode(Data(tag))
    }

    static func macCommand(macKey: Data, method: String, path: String, action: String, nonce: String, body: Data) -> String {
        let canonical = Data("c2s-req:\(method):\(path):\(action):\(nonce):\(sha256Hex(body))".utf8)
        let tag = HMAC<SHA256>.authenticationCode(for: canonical, using: SymmetricKey(data: macKey))
        return base64URLEncode(Data(tag))
    }

    static func verifyServerMac(
        macKey: Data,
        status: Int,
        action: String,
        nonce: String,
        nextNonce: String,
        body: Data,
        tlsEkm: String,
        actualB64: String
    ) -> Bool {
        let payload = Data("s2c-resp:\(status):\(action):\(nonce):\(nextNonce):\(sha256Hex(body)):\(tlsEkm)".utf8)
        return verifyHMAC(macKey: macKey, payload: payload, actualB64: actualB64)
    }

    static func verifyPairAck(macKey: Data, deviceId: String, nextNonce: String, tlsEkm: String, actualB64: String) -> Bool {
        verifyHMAC(macKey: macKey, payload: Data("s2c-pair:\(deviceId):\(nextNonce):\(tlsEkm)".utf8), actualB64: actualB64)
    }

    static func verifyStreamAck(macKey: Data, nonce: String, tlsEkm: String, actualB64: String) -> Bool {
        verifyHMAC(macKey: macKey, payload: Data("s2c-stream:\(nonce):\(tlsEkm)".utf8), actualB64: actualB64)
    }

    private static func verifyHMAC(macKey: Data, payload: Data, actualB64: String) -> Bool {
        guard !actualB64.isEmpty, let actual = base64URLDecode(actualB64) else {
            return false
        }
        let expected = Data(HMAC<SHA256>.authenticationCode(for: payload, using: SymmetricKey(data: macKey)))
        return constantTimeEqual(expected, actual)
    }

    static func constantTimeEqual(_ a: Data, _ b: Data) -> Bool {
        guard a.count == b.count else { return false }
        var diff: UInt8 = 0
        for (x, y) in zip(a, b) {
            diff |= x ^ y
        }
        return diff == 0
    }

    static func base64URLDecode(_ raw: String) -> Data? {
        var b64 = raw
            .replacingOccurrences(of: "-", with: "+")
            .replacingOccurrences(of: "_", with: "/")
        let rem = b64.count % 4
        if rem == 2 {
            b64.append("==")
        } else if rem == 3 {
            b64.append("=")
        } else if rem == 1 {
            return nil
        }
        return Data(base64Encoded: b64)
    }

    static func sha256Hex(_ data: Data) -> String {
        SHA256.hash(data: data).map { String(format: "%02x", $0) }.joined()
    }

    static func base64URLEncode(_ data: Data) -> String {
        data.base64EncodedString()
            .replacingOccurrences(of: "+", with: "-")
            .replacingOccurrences(of: "/", with: "_")
            .replacingOccurrences(of: "=", with: "")
    }
}
