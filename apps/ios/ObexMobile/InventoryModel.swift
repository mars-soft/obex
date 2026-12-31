import Foundation

enum AssetKind: String, CaseIterable {
    case key = "Keys"
    case code = "Code"
    case setting = "Settings"
}

enum RotationMode: String {
    case auto = "Auto"
    case guided = "Guided"
    case manual = "Manual"
    case vendor = "Vendor"
}

enum GroupBy: String, CaseIterable {
    case project = "Project"
    case machine = "Machine"
    case issuer = "Provider"
    case none = "Flat"

    func next() -> GroupBy {
        let all = GroupBy.allCases
        let idx = all.firstIndex(of: self) ?? 0
        return all[(idx + 1) % all.count]
    }
}

struct InventoryItem: Identifiable {
    let id: String
    let label: String
    let kind: AssetKind
    let issuer: String
    let rotation: RotationMode
    let readiness: String
    let purpose: String
    let usedBy: String
    let impact: String
    let sourceNotes: String
    let scope: String
    let location: String
    let absPath: String
    let connector: String
    let files: [String]
    let absFiles: [String]
    let count: Int
    let currentAlg: String
    let targetAlg: String?
    var targetAlgs: [String] = []
    var retirePolicy: String = ""
    var graceSeconds: Int = 0
    let tags: Set<String>

    var needsAction: Bool { targetAlg != nil }
    var canAutoRotate: Bool { rotation == .auto }
    var isVendorOrUnsupported: Bool { rotation == .vendor || readiness == "vendor-locked" }

    func matchesQuery(_ q: String) -> Bool {
        let trimmed = q.trimmingCharacters(in: .whitespacesAndNewlines)
        if trimmed.isEmpty { return true }
        let l = trimmed.lowercased()
        return label.lowercased().contains(l) ||
            issuer.lowercased().contains(l) ||
            scope.lowercased().contains(l) ||
            purpose.lowercased().contains(l) ||
            usedBy.lowercased().contains(l) ||
            location.lowercased().contains(l) ||
            currentAlg.lowercased().contains(l) ||
            (targetAlg?.lowercased().contains(l) == true) ||
            tags.contains(where: { $0.contains(l) }) ||
            files.contains(where: { $0.lowercased().contains(l) })
    }

    func groupKeys(for groupBy: GroupBy) -> [String] {
        switch groupBy {
        case .none:
            return ["All"]
        case .machine:
            let m = tags.filter { $0.hasPrefix("machine:") }.map { String($0.dropFirst(8)) }
            if !m.isEmpty { return m }
            if scope.hasPrefix("host:") { return [String(scope.dropFirst(5))] }
            return ["Other"]
        case .project:
            let p = tags.filter { $0.hasPrefix("project:") }.map { String($0.dropFirst(8)) }
            if !p.isEmpty { return p }
            if scope.hasPrefix("repo:") { return [String(scope.dropFirst(5))] }
            return ["Host & Fleet"]
        case .issuer:
            return [issuer.isEmpty ? "Other" : issuer]
        }
    }

    func whereLabel() -> String {
        if scope.hasPrefix("host:") { return String(scope.dropFirst(5)) }
        if scope.hasPrefix("repo:") { return String(scope.dropFirst(5)) }
        if scope.hasPrefix("tls:") { return String(scope.dropFirst(4)) }
        if scope.hasPrefix("broker:") { return issuer.isEmpty ? String(scope.dropFirst(7)) : issuer }
        return scope
    }

    func subtitle() -> String {
        let cur = ObexTheme.formatAlg(currentAlg)
        if isVendorOrUnsupported {
            return "\(whereLabel()) · \(cur) · vendor-owned"
        }
        let algPart = targetAlg.map { "\(cur) → \(ObexTheme.formatAlg($0))" } ?? cur
        if canAutoRotate {
            return "\(whereLabel()) · \(algPart) · \(needsAction ? "one-tap" : "safe · one-tap")"
        }
        switch kind {
        case .code: return "\(whereLabel()) · \(algPart) · edit code"
        case .setting: return "\(whereLabel()) · \(algPart) · \(issuer)"
        case .key: return "\(whereLabel()) · \(algPart) · migrate"
        }
    }
}

enum InventoryParser {
    static func parse(state: [String: Any]) -> [InventoryItem] {
        let raw = state["assets"] as? [[String: Any]] ?? []
        let plan = state["plan"] as? [String: Any] ?? [:]
        let byAsset = plan["byAsset"] as? [String: [String: Any]] ?? [:]
        let targetAlgsMap = plan["targetAlgs"] as? [String: [String]] ?? [:]

        return raw.map { a in
            let id = a["id"] as? String ?? ""
            let rawMeta = a["metadata"] as? [String: Any] ?? [:]
            let meta = rawMeta.mapValues { String(describing: $0) }
            let hint = byAsset[id]
            let scope = a["scope"] as? String ?? ""
            let connector = a["connector"] as? String ?? ""

            let kind: AssetKind
            switch (meta["kind"] ?? "").lowercased() {
            case "code": kind = .code
            case "setting": kind = .setting
            default: kind = .key
            }

            let readiness = (a["readiness"] as? String ?? "").lowercased()
            let rotation: RotationMode
            if readiness == "vendor-locked" || (meta["rotation"] ?? "").lowercased() == "vendor" {
                rotation = .vendor
            } else {
                switch (meta["rotation"] ?? "").lowercased() {
                case "auto": rotation = .auto
                case "guided": rotation = .guided
                default: rotation = .manual
                }
            }

            var tags = Set(
                (meta["tags"] ?? "")
                    .split(separator: ",")
                    .map { $0.trimmingCharacters(in: .whitespacesAndNewlines).lowercased() }
                    .filter { !$0.isEmpty }
            )
            if scope.hasPrefix("host:") { tags.insert("machine:\(scope.dropFirst(5).lowercased())") }
            if scope.hasPrefix("repo:") { tags.insert("project:\(scope.dropFirst(5).lowercased())") }

            let files = (meta["files"] ?? "")
                .split(separator: "\n")
                .map { $0.trimmingCharacters(in: .whitespacesAndNewlines) }
                .filter { !$0.isEmpty }
            let absFiles = (meta["absFiles"] ?? "")
                .split(separator: "\n")
                .map { $0.trimmingCharacters(in: .whitespacesAndNewlines) }
                .filter { !$0.isEmpty }

            let issuerRaw = meta["issuer"] ?? ""
            let issuer = issuerRaw.isEmpty ? inferIssuer(scope: scope, connector: connector) : issuerRaw
            let targetRaw = hint?["targetAlg"] as? String
            let targetAlg = (targetRaw?.isEmpty == false) ? targetRaw : nil
            let labelRaw = meta["label"] ?? ""
            let location = a["location"] as? String ?? ""
            let absPathRaw = meta["absPath"] ?? ""

            return InventoryItem(
                id: id,
                label: labelRaw.isEmpty ? (a["name"] as? String ?? id) : labelRaw,
                kind: kind,
                issuer: issuer,
                rotation: rotation,
                readiness: readiness,
                purpose: meta["purpose"] ?? "",
                usedBy: meta["usedBy"] ?? "",
                impact: meta["impact"] ?? "",
                sourceNotes: meta["sourceNotes"] ?? "",
                scope: scope,
                location: location,
                absPath: absPathRaw.isEmpty ? location : absPathRaw,
                connector: connector,
                files: files,
                absFiles: absFiles,
                count: Int(meta["count"] ?? "") ?? max(files.count, 1),
                currentAlg: a["currentAlg"] as? String ?? "",
                targetAlg: targetAlg,
                targetAlgs: targetAlgsMap[id] ?? [],
                retirePolicy: meta["retirePolicy"] ?? "",
                graceSeconds: Int(meta["graceSeconds"] ?? "") ?? 0,
                tags: tags
            )
        }
    }

    private static func inferIssuer(scope: String, connector: String) -> String {
        if connector == "host-ssh" { return "OpenSSH" }
        if connector == "github" || scope == "broker:github" { return "GitHub" }
        if connector == "hetzner" || scope == "broker:hetzner" { return "Hetzner" }
        if connector == "cloudflare" || scope == "broker:cloudflare" { return "Cloudflare" }
        if connector == "gcloud" || scope == "broker:gcloud" { return "Google Cloud" }
        if connector == "tunnel-wireguard" { return "Tailscale" }
        if scope.hasPrefix("repo:") { return String(scope.dropFirst(5)) }
        return "Local"
    }

    static func isRsaAlg(_ alg: String) -> Bool {
        let a = alg.lowercased()
        return a.contains("rsa") || a == "rs256" || a == "rs384" || a == "rs512" ||
            a == "ps256" || a == "ps384" || a == "ps512"
    }

    static func isPublicKeyAlg(_ alg: String) -> Bool {
        let a = alg.lowercased()
        if a.contains("mlkem") || a.contains("ml-kem") || a.contains("ml-dsa") || a.contains("sntrup") { return false }
        return isRsaAlg(a) || a.contains("ecdsa") || a.contains("ecdh") ||
            a == "es256" || a == "es384" || a == "es512" ||
            a == "p256" || a == "p-256" || a == "p384" || a == "p-384" || a == "p521" || a == "p-521" ||
            a == "secp256r1" || a == "secp256k1" || a == "secp384r1" || a == "secp521r1" || a == "prime256v1" ||
            a.contains("ed25519") || a.contains("ed448") || a == "eddsa" ||
            a == "x25519" || a == "age-x25519" || a == "x448" || a == "dsa" || a == "ssh-dss" ||
            a.hasPrefix("dsa-") || a == "dh-deprecated" || a == "ec-pairing"
    }
}
