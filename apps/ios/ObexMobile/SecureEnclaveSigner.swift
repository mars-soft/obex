import CryptoKit
import Foundation
import Security

enum ObexCryptoError: Error, LocalizedError {
    case keyGenerationFailed(OSStatus)
    case keyExportFailed
    case signatureFailed(String)
    case keychainFailed(OSStatus)

    var errorDescription: String? {
        switch self {
        case .keyGenerationFailed(let s): return "Key generation failed (\(s))"
        case .keyExportFailed: return "Failed to export public key"
        case .signatureFailed(let msg): return "Signature failed: \(msg)"
        case .keychainFailed(let s): return "Keychain storage failed (\(s))"
        }
    }
}

final class SecureEnclaveSigner {
    private let keyTag = "dev.obex.mobile.es256.v1".data(using: .utf8)!
    private let macService = "dev.obex.mobile.device.mac.v1"

    static let p256SPKIHeader = Data([
        0x30, 0x59, 0x30, 0x13, 0x06, 0x07, 0x2a, 0x86,
        0x48, 0xce, 0x3d, 0x02, 0x01, 0x06, 0x08, 0x2a,
        0x86, 0x48, 0xce, 0x3d, 0x03, 0x01, 0x07, 0x03,
        0x42, 0x00,
    ])

    func ensurePublicKeyPEM() throws -> String {
        let priv = try loadOrCreatePrivateKey()
        guard let pub = SecKeyCopyPublicKey(priv) else {
            throw ObexCryptoError.keyExportFailed
        }
        var err: Unmanaged<CFError>?
        guard let rawX963 = SecKeyCopyExternalRepresentation(pub, &err) as Data? else {
            throw ObexCryptoError.keyExportFailed
        }
        var spki = Self.p256SPKIHeader
        spki.append(rawX963)
        let b64 = spki.base64EncodedString(options: [.lineLength64Characters, .endLineWithLineFeed])
        return "-----BEGIN PUBLIC KEY-----\n\(b64)\n-----END PUBLIC KEY-----\n"
    }

    func signCommand(action: String, nonce: String, body: Data) throws -> String {
        let priv = try loadOrCreatePrivateKey()
        let bodyHash = Self.sha256Hex(body)
        let canonical = Data("\(action):\(nonce):\(bodyHash)".utf8)

        var cfErr: Unmanaged<CFError>?
        guard let der = SecKeyCreateSignature(
            priv,
            .ecdsaSignatureMessageX962SHA256,
            canonical as CFData,
            &cfErr
        ) as Data? else {
            throw ObexCryptoError.signatureFailed(cfErr?.takeRetainedValue().localizedDescription ?? "unknown")
        }
        let p1363 = try Self.derToP1363(der, coordLen: 32)
        return Self.base64URLEncode(p1363)
    }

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

    static func macCommand(macKey: Data, action: String, nonce: String, body: Data) -> String {
        let canonical = Data("c2s-req:\(action):\(nonce):\(sha256Hex(body))".utf8)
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

    private func loadOrCreatePrivateKey() throws -> SecKey {
        let query: [String: Any] = [
            kSecClass as String: kSecClassKey,
            kSecAttrApplicationTag as String: keyTag,
            kSecAttrKeyType as String: kSecAttrKeyTypeECSECPrimeRandom,
            kSecReturnRef as String: true,
        ]
        var item: CFTypeRef?
        let status = SecItemCopyMatching(query as CFDictionary, &item)
        if status == errSecSuccess, let key = item {
            return (key as! SecKey)
        }

        let enclaveAccess = SecAccessControlCreateWithFlags(
            kCFAllocatorDefault,
            kSecAttrAccessibleWhenUnlockedThisDeviceOnly,
            [.privateKeyUsage],
            nil
        )
        var attrs: [String: Any] = [
            kSecAttrKeyType as String: kSecAttrKeyTypeECSECPrimeRandom,
            kSecAttrKeySizeInBits as String: 256,
            kSecAttrTokenID as String: kSecAttrTokenIDSecureEnclave,
            kSecPrivateKeyAttrs as String: [
                kSecAttrIsPermanent as String: true,
                kSecAttrApplicationTag as String: keyTag,
                kSecAttrAccessControl as String: enclaveAccess as Any,
            ],
        ]
        var cfErr: Unmanaged<CFError>?
        if let key = SecKeyCreateRandomKey(attrs as CFDictionary, &cfErr) {
            return key
        }
        attrs.removeValue(forKey: kSecAttrTokenID as String)
        attrs[kSecPrivateKeyAttrs as String] = [
            kSecAttrIsPermanent as String: true,
            kSecAttrApplicationTag as String: keyTag,
        ]
        guard let fallback = SecKeyCreateRandomKey(attrs as CFDictionary, &cfErr) else {
            throw ObexCryptoError.keyGenerationFailed(errSecParam)
        }
        return fallback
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

    static func derToP1363(_ der: Data, coordLen: Int) throws -> Data {
        let bytes = [UInt8](der)
        guard bytes.count >= 8, bytes[0] == 0x30 else {
            throw ObexCryptoError.signatureFailed("invalid DER sequence")
        }
        var idx = 2
        if (bytes[1] & 0x80) != 0 {
            idx += Int(bytes[1] & 0x7f)
        }
        guard idx + 2 < bytes.count, bytes[idx] == 0x02 else {
            throw ObexCryptoError.signatureFailed("missing ASN.1 r")
        }
        let rLen = Int(bytes[idx + 1])
        let rSlice = Array(bytes[(idx + 2)..<(idx + 2 + rLen)])
        idx += 2 + rLen
        guard idx + 2 <= bytes.count, bytes[idx] == 0x02 else {
            throw ObexCryptoError.signatureFailed("missing ASN.1 s")
        }
        let sLen = Int(bytes[idx + 1])
        let sSlice = Array(bytes[(idx + 2)..<(idx + 2 + sLen)])

        var out = [UInt8](repeating: 0, count: coordLen * 2)
        try copyUnsigned(rSlice, into: &out, offset: 0, len: coordLen)
        try copyUnsigned(sSlice, into: &out, offset: coordLen, len: coordLen)
        return Data(out)
    }

    private static func copyUnsigned(_ src: [UInt8], into dst: inout [UInt8], offset: Int, len: Int) throws {
        var start = 0
        while start < src.count && src[start] == 0 { start += 1 }
        let count = src.count - start
        guard count <= len else {
            throw ObexCryptoError.signatureFailed("ECDSA scalar overflow")
        }
        for i in 0..<count {
            dst[offset + (len - count) + i] = src[start + i]
        }
    }
}
