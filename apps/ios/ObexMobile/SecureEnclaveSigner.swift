import CryptoKit
import Foundation
import Security

enum ObexCryptoError: Error, LocalizedError {
    case keyGenerationFailed(OSStatus)
    case keyExportFailed
    case signatureFailed(String)

    var errorDescription: String? {
        switch self {
        case .keyGenerationFailed(let s): return "Key generation failed (\(s))"
        case .keyExportFailed: return "Failed to export public key"
        case .signatureFailed(let msg): return "Signature failed: \(msg)"
        }
    }
}

final class SecureEnclaveSigner {
    private let keyTag = "dev.obex.mobile.es256.v1".data(using: .utf8)!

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
