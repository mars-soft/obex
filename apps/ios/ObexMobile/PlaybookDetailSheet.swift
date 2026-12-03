import SwiftUI

struct PlaybookDetailSheet: View {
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
                    Button("Close") { dismiss() }
                        .font(.system(size: 13, weight: .medium))
                        .foregroundStyle(ObexTheme.inkDim)
                        .buttonStyle(.plain)
                }

                Text("\(item.summary.scenario)  ·  sha256:\(item.summary.canonicalSha256.prefix(12))  ·  \(pinnedLocal ? "LOCKED ON PHONE" : "NOT LOCKED YET")")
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
                    Button { onOpenVault() } label: {
                        Text("Missing saved token(s): \(missingCreds.joined(separator: ", "))  ·  Tap to add →")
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
                            title: "Approve & lock on phone",
                            fill: ObexTheme.ink,
                            foreground: ObexTheme.inkDark,
                            disabled: running
                        ) {
                            Task { await approveAndPin() }
                        }
                    } else if item.summary.tier == "phone-direct" {
                        ObexCTAButton(
                            title: "Run kill-switch now",
                            fill: ObexTheme.ember,
                            foreground: ObexTheme.ink,
                            disabled: running
                        ) {
                            Task { await execute(dryRun: false) }
                        }
                    }

                    ObexCTAButton(
                        title: "Test safely (dry run)",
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
            _ = try await VaultStore.shared.authenticate(reason: "Lock \(item.summary.name) (\(item.summary.canonicalSha256.prefix(12)))")
            VaultStore.shared.approvePlaybookLocally(playbookId: item.summary.id, canonicalSha256: item.summary.canonicalSha256)
            pinnedLocal = true
            let (nodeOK, nodeMsg) = await onApproveOnNode(item.summary.id, item.summary.canonicalSha256)
            runResultColor = nodeOK ? ObexTheme.live : ObexTheme.warn
            runResult = nodeOK ? "Locked on phone & computer" : "Locked on phone · \(nodeMsg)"
            onRefresh()
        } catch {
            runResultColor = ObexTheme.ember
            runResult = error.localizedDescription
        }
    }

    private func execute(dryRun: Bool) async {
        running = true
        defer { running = false }
        let reason = dryRun ? "Unlock tokens to test \(item.summary.name)" : "Run kill-switch: \(item.summary.name)"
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
                runResult = ok ? "Kill-switch completed" : (lastErr.isEmpty ? "Stopped on error" : lastErr)
            }
        } catch {
            runResultColor = ObexTheme.ember
            runResult = error.localizedDescription
        }
    }
}
