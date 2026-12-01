import SwiftUI

private struct InspectedPlaybook: Identifiable {
    let wrapperJSON: String
    let summary: PlaybookSummaryModel
    var id: String { summary.id }
}

struct BreakGlassSheet: View {
    @Environment(\.dismiss) private var dismiss
    let onApproveOnNode: (String, String) async -> (Bool, String)
    let onSyncFromNode: () async -> Bool
    let onVaultChanged: () -> Void

    @State private var playbooks: [InspectedPlaybook] = []
    @State private var credIds: Set<String> = []
    @State private var showVault = false
    @State private var pendingOpenVault = false
    @State private var selected: InspectedPlaybook?
    @State private var syncBanner = ""

    var body: some View {
        ObexSheetContainer {
            VStack(alignment: .leading, spacing: 0) {
                HStack(alignment: .center, spacing: 8) {
                    Text("Break Glass")
                        .font(.system(size: 18, weight: .medium))
                        .foregroundStyle(ObexTheme.ink)
                    Spacer()
                    Button {
                        showVault = true
                    } label: {
                        Text("Vault (\(credIds.count))")
                            .font(.system(size: 12, design: .monospaced))
                            .foregroundStyle(ObexTheme.ink)
                            .padding(.horizontal, 10)
                            .padding(.vertical, 6)
                            .background(ObexTheme.surfaceMuted)
                            .clipShape(RoundedRectangle(cornerRadius: 10))
                    }
                    .buttonStyle(.plain)

                    Button("Done") {
                        dismiss()
                    }
                    .font(.system(size: 13, weight: .medium))
                    .foregroundStyle(ObexTheme.inkDim)
                    .buttonStyle(.plain)
                }
                .padding(.bottom, 4)

                Text("Phone-pinned SHA-256 approvals · runs directly over HTTPS even when your laptop is offline.")
                    .font(.system(size: 12))
                    .foregroundStyle(ObexTheme.inkDim)
                    .padding(.bottom, 10)

                if !syncBanner.isEmpty {
                    Text(syncBanner)
                        .font(.system(size: 11, design: .monospaced))
                        .foregroundStyle(ObexTheme.live)
                        .padding(.bottom, 8)
                }

                ScrollView {
                    VStack(alignment: .leading, spacing: 0) {
                        if playbooks.isEmpty {
                            Text("No break-glass playbooks synced yet.\n\nUse the Obex MCP / Skill (`obex mcp` or `obex playbook scaffold`) to author playbooks for your stack, then approve their SHA-256 hash on this phone.")
                                .font(.system(size: 13))
                                .foregroundStyle(ObexTheme.inkDim)
                                .padding(.vertical, 10)
                        } else {
                            ForEach(Array(playbooks.enumerated()), id: \.element.id) { idx, item in
                                if idx > 0 { ObexDivider() }
                                Button {
                                    selected = item
                                } label: {
                                    PlaybookDarkRow(item: item, credIds: credIds)
                                }
                                .buttonStyle(.plain)
                            }
                        }
                    }
                }
                .frame(maxHeight: .infinity)
                .padding(.bottom, 10)

                Button {
                    Task {
                        let ok = await onSyncFromNode()
                        reload()
                        syncBanner = ok ? "Playbooks synced" : "Offline — showing cached playbooks"
                    }
                } label: {
                    Text("Sync playbooks from node")
                        .font(.system(size: 13, weight: .medium))
                        .foregroundStyle(ObexTheme.inkDim)
                        .frame(maxWidth: .infinity, minHeight: 42)
                }
                .buttonStyle(.plain)
            }
            .padding(.horizontal, 22)
            .padding(.bottom, 22)
        }
        .onAppear { reload() }
        .sheet(isPresented: $showVault) {
            VaultSheet {
                reload()
                onVaultChanged()
            }
        }
        .sheet(item: $selected, onDismiss: {
            if pendingOpenVault {
                pendingOpenVault = false
                showVault = true
            }
        }) { item in
            PlaybookDetailDarkSheet(
                item: item,
                credIds: Set(VaultStore.shared.listCredentials().map { $0.id }),
                onApproveOnNode: onApproveOnNode,
                onOpenVault: {
                    pendingOpenVault = true
                    selected = nil
                },
                onRefresh: {
                    Task {
                        _ = await onSyncFromNode()
                        reload()
                        onVaultChanged()
                    }
                }
            )
        }
    }

    private func reload() {
        credIds = Set(VaultStore.shared.listCredentials().map { $0.id })
        let wrappers = VaultStore.shared.loadCachedPlaybookWrappers()
        playbooks = wrappers.compactMap { raw in
            guard let summary = ObexCoreBridge.inspectPlaybook(raw) else { return nil }
            return InspectedPlaybook(wrapperJSON: raw, summary: summary)
        }
    }
}

private struct PlaybookDarkRow: View {
    let item: InspectedPlaybook
    let credIds: Set<String>

    private var badge: (String, Color) {
        if item.summary.tier == "portal-checklist" { return ("PORTAL", ObexTheme.inkDim) }
        let pin = VaultStore.shared.localApprovedSha(playbookId: item.summary.id)
        let armed = ObexCoreBridge.isPlaybookPinned(item.wrapperJSON, pinnedSha: pin)
        if !armed { return ("UNPINNED", ObexTheme.warn) }
        let missing = item.summary.requiredCredRefs.filter { !credIds.contains($0) }
        if !missing.isEmpty { return ("NEEDS TOKEN", ObexTheme.warn) }
        return ("ARMED", ObexTheme.live)
    }

    private var stepCount: Int {
        guard let data = item.summary.canonicalJson.data(using: .utf8),
              let obj = try? JSONSerialization.jsonObject(with: data) as? [String: Any],
              let steps = obj["steps"] as? [[String: Any]] else { return 0 }
        return steps.count
    }

    var body: some View {
        let (label, color) = badge
        VStack(alignment: .leading, spacing: 3) {
            HStack(alignment: .center) {
                Text(item.summary.name.isEmpty ? item.summary.id : item.summary.name)
                    .font(.system(size: 15, weight: .medium))
                    .foregroundStyle(ObexTheme.ink)
                Spacer()
                Text(label)
                    .font(.system(size: 10, design: .monospaced))
                    .foregroundStyle(color)
                    .padding(.horizontal, 7)
                    .padding(.vertical, 3)
                    .background(ObexTheme.surfaceMuted)
                    .clipShape(RoundedRectangle(cornerRadius: 8))
            }
            Text("\(item.summary.scenario.replacingOccurrences(of: "-", with: " "))  ·  \(stepCount) step\(stepCount == 1 ? "" : "s")  ·  \(item.summary.tier)")
                .font(.system(size: 12, design: .monospaced))
                .foregroundStyle(ObexTheme.inkMute)
        }
        .padding(.vertical, 11)
        .contentShape(Rectangle())
    }
}

private struct PlaybookDetailDarkSheet: View {
    @Environment(\.dismiss) private var dismiss
    let item: InspectedPlaybook
    let credIds: Set<String>
    let onApproveOnNode: (String, String) async -> (Bool, String)
    let onOpenVault: () -> Void
    let onRefresh: () -> Void

    @State private var stepStatus: [String: (String, String)] = [:]
    @State private var runResult = ""
    @State private var runResultColor: Color = ObexTheme.live
    @State private var running = false
    @State private var pinnedLocal = false

    private var canonicalObj: [String: Any] {
        guard let data = item.summary.canonicalJson.data(using: .utf8),
              let obj = try? JSONSerialization.jsonObject(with: data) as? [String: Any] else {
            return [:]
        }
        return obj
    }

    private var varsList: [(String, String)] {
        let map = canonicalObj["vars"] as? [String: Any] ?? [:]
        return map.map { ($0.key, String(describing: $0.value)) }.sorted { $0.0 < $1.0 }
    }

    private var stepsArray: [[String: Any]] {
        canonicalObj["steps"] as? [[String: Any]] ?? []
    }

    private var missingCreds: [String] {
        item.summary.requiredCredRefs.filter { !credIds.contains($0) }
    }

    var body: some View {
        ObexSheetContainer {
            VStack(alignment: .leading, spacing: 0) {
                HStack(alignment: .top, spacing: 10) {
                    Text(item.summary.name.isEmpty ? item.summary.id : item.summary.name)
                        .font(.system(size: 17, weight: .medium))
                        .foregroundStyle(ObexTheme.ink)
                    Spacer()
                    Button("Close") {
                        dismiss()
                    }
                    .font(.system(size: 13, weight: .medium))
                    .foregroundStyle(ObexTheme.inkDim)
                    .buttonStyle(.plain)
                }

                Text("\(item.summary.scenario)  ·  sha256:\(item.summary.canonicalSha256.prefix(12))  ·  \(pinnedLocal ? "PINNED ON PHONE" : "NOT PINNED ON PHONE")")
                    .font(.system(size: 11, design: .monospaced))
                    .foregroundStyle(pinnedLocal ? ObexTheme.live : ObexTheme.warn)
                    .padding(.top, 3)
                    .padding(.bottom, 8)

                if let desc = item.summary.description, !desc.isEmpty {
                    Text(desc)
                        .font(.system(size: 13))
                        .foregroundStyle(ObexTheme.inkDim)
                        .padding(.bottom, 10)
                }

                if !missingCreds.isEmpty {
                    Button {
                        onOpenVault()
                    } label: {
                        Text("Missing vault token(s): \(missingCreds.joined(separator: ", "))  ·  Tap to add →")
                            .font(.system(size: 12, design: .monospaced))
                            .foregroundStyle(ObexTheme.warn)
                            .frame(maxWidth: .infinity, alignment: .leading)
                            .padding(.bottom, 8)
                    }
                    .buttonStyle(.plain)
                }

                if !runResult.isEmpty {
                    Text(runResult)
                        .font(.system(size: 11, design: .monospaced))
                        .foregroundStyle(runResultColor)
                        .padding(.bottom, 8)
                }

                ScrollView {
                    VStack(alignment: .leading, spacing: 0) {
                        if !varsList.isEmpty {
                            let lines = "Vars:\n" + varsList.map { "\($0.0) = \($0.1)" }.joined(separator: "\n")
                            Text(lines)
                                .font(.system(size: 11, design: .monospaced))
                                .foregroundStyle(ObexTheme.inkDim)
                                .frame(maxWidth: .infinity, alignment: .leading)
                                .padding(10)
                                .background(ObexTheme.surfaceMuted)
                                .clipShape(RoundedRectangle(cornerRadius: 8))
                                .padding(.bottom, 8)
                        }

                        ForEach(Array(stepsArray.enumerated()), id: \.offset) { idx, st in
                            if idx > 0 { ObexDivider() }
                            stepRow(idx: idx, st: st)
                        }
                    }
                }
                .frame(maxHeight: .infinity)
                .padding(.bottom, 12)

                VStack(spacing: 8) {
                    if !pinnedLocal {
                        ObexCTAButton(
                            title: "Approve & pin on phone",
                            fill: ObexTheme.ink,
                            foreground: ObexTheme.inkDark,
                            disabled: running
                        ) {
                            Task { await approveAndPin() }
                        }
                    } else if item.summary.tier == "phone-direct" {
                        ObexCTAButton(
                            title: "Execute break glass",
                            fill: ObexTheme.ember,
                            foreground: ObexTheme.ink,
                            disabled: running
                        ) {
                            Task { await execute(dryRun: false) }
                        }
                    }

                    ObexCTAButton(
                        title: "Test preflight (dry run)",
                        fill: ObexTheme.surfaceMuted,
                        foreground: ObexTheme.ink,
                        disabled: running
                    ) {
                        Task { await execute(dryRun: true) }
                    }
                }
            }
            .padding(.horizontal, 22)
            .padding(.bottom, 22)
        }
        .onAppear {
            let pin = VaultStore.shared.localApprovedSha(playbookId: item.summary.id)
            pinnedLocal = ObexCoreBridge.isPlaybookPinned(item.wrapperJSON, pinnedSha: pin)
        }
    }

    private func stepRow(idx: Int, st: [String: Any]) -> some View {
        let sid = st["id"] as? String ?? "step-\(idx)"
        let action = st["action"] as? String ?? ""
        let statusPair = stepStatus[sid]

        return VStack(alignment: .leading, spacing: 3) {
            Text("\(idx + 1). \(st["name"] as? String ?? sid)  (\(st["provider"] as? String ?? ""))")
                .font(.system(size: 14, weight: .medium))
                .foregroundStyle(ObexTheme.ink)

            Text(stepTargetLine(st, action: action))
                .font(.system(size: 11, design: .monospaced))
                .foregroundStyle(ObexTheme.inkMute)

            if let body = st["body"] as? String, !body.isEmpty {
                Text("body: \(body)")
                    .font(.system(size: 10, design: .monospaced))
                    .foregroundStyle(ObexTheme.inkDim)
            }
            if let headers = st["headers"] as? [String: Any], !headers.isEmpty {
                let formatted = headers.map { ($0.key, String(describing: $0.value)) }
                    .sorted { $0.0 < $1.0 }
                    .map { "\($0.0): \($0.1)" }
                    .joined(separator: ", ")
                Text("headers: \(formatted)")
                    .font(.system(size: 10, design: .monospaced))
                    .foregroundStyle(ObexTheme.inkDim)
            }
            if let dryUrl = st["dryRunUrl"] as? String, !dryUrl.isEmpty {
                let dm = (st["dryRunMethod"] as? String)?.isEmpty == false ? (st["dryRunMethod"] as? String ?? "GET") : "GET"
                Text("dry-run: \(dm) \(dryUrl)")
                    .font(.system(size: 10, design: .monospaced))
                    .foregroundStyle(ObexTheme.inkMute)
            }
            if action == "portal.checklist", let purl = st["portalUrl"] as? String, let u = URL(string: purl), purl.hasPrefix("https://") {
                Link("Open vendor portal ↗", destination: u)
                    .font(.system(size: 12, weight: .medium))
                    .foregroundStyle(ObexTheme.live)
                    .padding(.top, 2)
            }
            Text(statusPair.map { "\($0.0) · \($0.1)" } ?? "Ready")
                .font(.system(size: 11, design: .monospaced))
                .foregroundStyle(colorForStatus(statusPair?.0))
                .padding(.top, 1)
        }
        .padding(.vertical, 8)
    }

    private func stepTargetLine(_ st: [String: Any], action: String) -> String {
        switch action {
        case "portal.checklist": return st["portalUrl"] as? String ?? ""
        case "generate.secret":
            let gen = st["generate"] as? [String: Any]
            return "CSPRNG \(gen?["bytes"] as? Int ?? 32) bytes on device"
        default:
            return "\(st["method"] as? String ?? "") \(st["url"] as? String ?? "")"
        }
    }

    private func colorForStatus(_ status: String?) -> Color {
        switch status {
        case "OK": return ObexTheme.live
        case "FAILED": return ObexTheme.ember
        case "PORTAL", "RUNNING": return ObexTheme.warn
        default: return ObexTheme.inkDim
        }
    }

    private func approveAndPin() async {
        do {
            _ = try await VaultStore.shared.authenticate(reason: "Pin \(item.summary.name) (\(item.summary.canonicalSha256.prefix(12)))")
            VaultStore.shared.approvePlaybookLocally(playbookId: item.summary.id, canonicalSha256: item.summary.canonicalSha256)
            pinnedLocal = true
            let (nodeOK, nodeMsg) = await onApproveOnNode(item.summary.id, item.summary.canonicalSha256)
            runResultColor = nodeOK ? ObexTheme.live : ObexTheme.warn
            runResult = nodeOK
                ? "Pinned on phone & node (sha256:\(item.summary.canonicalSha256.prefix(12)))"
                : "Pinned on phone · \(nodeMsg)"
            onRefresh()
        } catch {
            runResultColor = ObexTheme.ember
            runResult = error.localizedDescription
        }
    }

    private func execute(dryRun: Bool) async {
        running = true
        defer { running = false }
        let reason = dryRun ? "Unlock vault for preflight (\(item.summary.name))" : "Execute break glass: \(item.summary.name)"
        do {
            let authCtx = try await VaultStore.shared.authenticate(reason: reason)
            let refs = item.summary.requiredCredRefs
            let pin = dryRun ? "" : VaultStore.shared.localApprovedSha(playbookId: item.summary.id)
            let wrapper = item.wrapperJSON
            let (ok, lastErr) = try await Task.detached(priority: .userInitiated) {
                let creds = try VaultStore.shared.decryptAll(refs: refs, authContext: authCtx, reason: reason)
                return ObexCoreBridge.executePlaybook(wrapperJSON: wrapper, pinnedSha: pin, dryRun: dryRun, creds: creds) { upd in
                    Task { @MainActor in
                        stepStatus[upd.stepId] = (upd.status, upd.message)
                    }
                }
            }.value
            runResultColor = ok ? ObexTheme.live : ObexTheme.ember
            if dryRun {
                runResult = ok ? "Dry run passed" : (lastErr.isEmpty ? "Dry run found issues" : "Dry run failed: \(lastErr)")
            } else {
                runResult = ok ? "Break-glass playbook completed" : (lastErr.isEmpty ? "Playbook stopped on error" : lastErr)
            }
        } catch {
            runResultColor = ObexTheme.ember
            runResult = error.localizedDescription
        }
    }
}
