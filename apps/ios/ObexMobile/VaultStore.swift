import Foundation
import LocalAuthentication
import Security

struct VaultCredMeta: Codable, Identifiable {
    let id: String
    let provider: String
    let label: String
    let authMode: String
    let authHeader: String
    let authPrefix: String
    let allowedHosts: [String]
    let createdAt: Int64
    let protection: String?
}

struct VaultSecret: Codable {
    let token: String
    let secretKey: String
    let sessionToken: String
}

struct ProviderCatalogItem: Codable, Identifiable {
    let id: String
    let name: String
    let category: String
    let authMode: String
    let authHeader: String?
    let authPrefix: String?
    let allowedHosts: [String]
    let allowCustomHost: Bool?
    let tokenSetupUrl: String
    let leastPrivilegeScopes: String
    let preflightMethod: String?
    let preflightUrl: String?
    let portalOnlyNote: String?
}

struct PlaybookSummaryModel: Codable {
    let id: String
    let name: String
    let scenario: String
    let tier: String
    let description: String?
    let canonicalSha256: String
    let canonicalJson: String
    let requiredCredRefs: [String]
    let valid: Bool
    let errors: [String]?
}

struct StepProgressUpdate {
    let stepId: String
    let status: String
    let message: String
}

enum VaultStoreError: Error, LocalizedError {
    case keychainFailure(OSStatus)
    case authCancelled
    case devicePasscodeRequired
    case notFound(String)

    var errorDescription: String? {
        switch self {
        case .keychainFailure(let s): return "Keychain error (\(s))"
        case .authCancelled: return "Biometric authentication cancelled"
        case .devicePasscodeRequired: return "Enable Face ID, Touch ID, or a device passcode in iOS Settings to use the break-glass vault"
        case .notFound(let ref): return "Vault credential \(ref) not found"
        }
    }
}

final class VaultStore {
    static let shared = VaultStore()

    private let serviceSecrets = "dev.obex.mobile.vault.secret.v1"
    private let serviceMeta = "dev.obex.mobile.vault.meta.v1"
    private let servicePins = "dev.obex.mobile.vault.pins.v1"
    private let servicePlaybooks = "dev.obex.mobile.vault.playbooks.v1"
    private let accountMeta = "creds_index"
    private let accountPins = "playbook_pins"
    private let accountPlaybooks = "playbooks_cache"

    private var cachedCatalog: [ProviderCatalogItem] = []

    func protectionLabel() -> String {
        #if targetEnvironment(simulator)
        return "Simulator Keychain (no hardware enclave)"
        #else
        let creds = listCredentials()
        if creds.contains(where: { $0.protection == "passcode" }) {
            return "Keychain (Passcode + ThisDeviceOnly)"
        }
        let ctx = LAContext()
        var err: NSError?
        if ctx.canEvaluatePolicy(.deviceOwnerAuthenticationWithBiometrics, error: &err) {
            return "Keychain (BiometryCurrentSet + ThisDeviceOnly)"
        }
        if ctx.canEvaluatePolicy(.deviceOwnerAuthentication, error: &err) {
            return "Keychain (Passcode + ThisDeviceOnly)"
        }
        return "Passcode required — enable Face ID or Passcode"
        #endif
    }

    func loadProviders() -> [ProviderCatalogItem] {
        if !cachedCatalog.isEmpty { return cachedCatalog }
        let items = ObexCoreBridge.loadCatalog()
        if !items.isEmpty { cachedCatalog = items }
        return items
    }

    func authenticate(reason: String) async throws -> LAContext {
        let ctx = LAContext()
        #if targetEnvironment(simulator)
        return ctx
        #else
        var err: NSError?
        guard ctx.canEvaluatePolicy(.deviceOwnerAuthentication, error: &err) else {
            throw VaultStoreError.devicePasscodeRequired
        }
        let ok = try await ctx.evaluatePolicy(.deviceOwnerAuthentication, localizedReason: reason)
        if !ok { throw VaultStoreError.authCancelled }
        return ctx
        #endif
    }

    func listCredentials() -> [VaultCredMeta] {
        guard let data = readGeneric(service: serviceMeta, account: accountMeta),
              let list = try? JSONDecoder().decode([VaultCredMeta].self, from: data) else {
            return []
        }
        return list
    }

    func saveCredential(meta: VaultCredMeta, secret: VaultSecret) throws {
        let secretData = try JSONEncoder().encode(secret)
        let protection = try writeSecret(account: meta.id, data: secretData)
        let storedMeta = VaultCredMeta(
            id: meta.id,
            provider: meta.provider,
            label: meta.label,
            authMode: meta.authMode,
            authHeader: meta.authHeader,
            authPrefix: meta.authPrefix,
            allowedHosts: meta.allowedHosts,
            createdAt: meta.createdAt,
            protection: protection
        )

        var list = listCredentials().filter { $0.id != meta.id }
        list.append(storedMeta)
        let metaData = try JSONEncoder().encode(list)
        try writeGeneric(service: serviceMeta, account: accountMeta, data: metaData)
    }

    func decryptCredential(id: String, authContext: LAContext, reason: String) throws -> (VaultCredMeta, VaultSecret) {
        guard let meta = listCredentials().first(where: { $0.id == id }) else {
            throw VaultStoreError.notFound(id)
        }
        let data = try readSecret(account: id, authContext: authContext, reason: reason)
        let sec = try JSONDecoder().decode(VaultSecret.self, from: data)
        return (meta, sec)
    }

    func decryptAll(refs: [String], authContext: LAContext, reason: String) throws -> [String: (VaultCredMeta, VaultSecret)] {
        var out: [String: (VaultCredMeta, VaultSecret)] = [:]
        for ref in refs {
            out[ref] = try decryptCredential(id: ref, authContext: authContext, reason: reason)
        }
        return out
    }

    func deleteCredential(id: String) {
        deleteItem(service: serviceSecrets, account: id)
        let next = listCredentials().filter { $0.id != id }
        if let data = try? JSONEncoder().encode(next) {
            try? writeGeneric(service: serviceMeta, account: accountMeta, data: data)
        }
    }

    func approvePlaybookLocally(playbookId: String, canonicalSha256: String) {
        let cleanId = playbookId.trimmingCharacters(in: .whitespacesAndNewlines)
        let cleanSha = canonicalSha256.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
        guard !cleanId.isEmpty, !cleanSha.isEmpty else { return }
        var pins = loadPinMap()
        pins[cleanId] = cleanSha
        if let data = try? JSONEncoder().encode(pins) {
            try? writeGeneric(service: servicePins, account: accountPins, data: data)
        }
    }

    func localApprovedSha(playbookId: String) -> String {
        loadPinMap()[playbookId] ?? ""
    }

    func cacheSyncedPlaybooks(rawArrayJSON: [[String: Any]]) {
        guard let data = try? JSONSerialization.data(withJSONObject: rawArrayJSON) else { return }
        try? writeGeneric(service: servicePlaybooks, account: accountPlaybooks, data: data)
    }

    func loadCachedPlaybookWrappers() -> [String] {
        guard let data = readGeneric(service: servicePlaybooks, account: accountPlaybooks),
              let arr = try? JSONSerialization.jsonObject(with: data) as? [[String: Any]] else {
            return []
        }
        return arr.compactMap { obj in
            guard let itemData = try? JSONSerialization.data(withJSONObject: obj),
                  let str = String(data: itemData, encoding: .utf8) else { return nil }
            return str
        }
    }

    private func loadPinMap() -> [String: String] {
        guard let data = readGeneric(service: servicePins, account: accountPins),
              let map = try? JSONDecoder().decode([String: String].self, from: data) else {
            return [:]
        }
        return map
    }

    private func writeSecret(account: String, data: Data) throws -> String {
        deleteItem(service: serviceSecrets, account: account)
        var query: [String: Any] = [
            kSecClass as String: kSecClassGenericPassword,
            kSecAttrService as String: serviceSecrets,
            kSecAttrAccount as String: account,
            kSecValueData as String: data,
        ]
        #if targetEnvironment(simulator)
        query[kSecAttrAccessible as String] = kSecAttrAccessibleWhenUnlockedThisDeviceOnly
        let status = SecItemAdd(query as CFDictionary, nil)
        guard status == errSecSuccess else { throw VaultStoreError.keychainFailure(status) }
        return "simulator"
        #else
        let ctx = LAContext()
        var bioErr: NSError?
        var passErr: NSError?
        if ctx.canEvaluatePolicy(.deviceOwnerAuthenticationWithBiometrics, error: &bioErr) {
            var cfErr: Unmanaged<CFError>?
            guard let ac = SecAccessControlCreateWithFlags(
                kCFAllocatorDefault,
                kSecAttrAccessibleWhenPasscodeSetThisDeviceOnly,
                [.biometryCurrentSet],
                &cfErr
            ) else {
                throw VaultStoreError.keychainFailure(errSecParam)
            }
            query[kSecAttrAccessControl as String] = ac
            let status = SecItemAdd(query as CFDictionary, nil)
            guard status == errSecSuccess else { throw VaultStoreError.keychainFailure(status) }
            return "biometry"
        }
        if ctx.canEvaluatePolicy(.deviceOwnerAuthentication, error: &passErr) {
            var cfErr: Unmanaged<CFError>?
            guard let ac = SecAccessControlCreateWithFlags(
                kCFAllocatorDefault,
                kSecAttrAccessibleWhenPasscodeSetThisDeviceOnly,
                [.devicePasscode],
                &cfErr
            ) else {
                throw VaultStoreError.keychainFailure(errSecParam)
            }
            query[kSecAttrAccessControl as String] = ac
            let status = SecItemAdd(query as CFDictionary, nil)
            guard status == errSecSuccess else { throw VaultStoreError.keychainFailure(status) }
            return "passcode"
        }
        throw VaultStoreError.devicePasscodeRequired
        #endif
    }

    private func readSecret(account: String, authContext: LAContext, reason: String) throws -> Data {
        authContext.localizedReason = reason
        let query: [String: Any] = [
            kSecClass as String: kSecClassGenericPassword,
            kSecAttrService as String: serviceSecrets,
            kSecAttrAccount as String: account,
            kSecReturnData as String: true,
            kSecMatchLimit as String: kSecMatchLimitOne,
            kSecUseAuthenticationContext as String: authContext,
        ]
        var item: CFTypeRef?
        let status = SecItemCopyMatching(query as CFDictionary, &item)
        guard status == errSecSuccess, let data = item as? Data else {
            throw VaultStoreError.keychainFailure(status)
        }
        return data
    }

    private func writeGeneric(service: String, account: String, data: Data) throws {
        deleteItem(service: service, account: account)
        let query: [String: Any] = [
            kSecClass as String: kSecClassGenericPassword,
            kSecAttrService as String: service,
            kSecAttrAccount as String: account,
            kSecAttrAccessible as String: kSecAttrAccessibleWhenUnlockedThisDeviceOnly,
            kSecValueData as String: data,
        ]
        let status = SecItemAdd(query as CFDictionary, nil)
        guard status == errSecSuccess else { throw VaultStoreError.keychainFailure(status) }
    }

    private func readGeneric(service: String, account: String) -> Data? {
        let query: [String: Any] = [
            kSecClass as String: kSecClassGenericPassword,
            kSecAttrService as String: service,
            kSecAttrAccount as String: account,
            kSecReturnData as String: true,
            kSecMatchLimit as String: kSecMatchLimitOne,
        ]
        var item: CFTypeRef?
        let status = SecItemCopyMatching(query as CFDictionary, &item)
        guard status == errSecSuccess else { return nil }
        return item as? Data
    }

    func playbookSummaryCounts() -> (total: Int, armed: Int) {
        let wrappers = loadCachedPlaybookWrappers()
        let credIds = Set(listCredentials().map { $0.id })
        let armed = wrappers.filter { raw in
            guard let summary = ObexCoreBridge.inspectPlaybook(raw), summary.tier == "phone-direct" else { return false }
            let pin = localApprovedSha(playbookId: summary.id)
            return ObexCoreBridge.isPlaybookPinned(raw, pinnedSha: pin) && summary.requiredCredRefs.allSatisfy { credIds.contains($0) }
        }.count
        return (wrappers.count, armed)
    }

    private func deleteItem(service: String, account: String) {
        let query: [String: Any] = [
            kSecClass as String: kSecClassGenericPassword,
            kSecAttrService as String: service,
            kSecAttrAccount as String: account,
        ]
        SecItemDelete(query as CFDictionary)
    }
}
