import SwiftUI

struct InspectedPlaybook: Identifiable {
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
                    Text("Emergency kill-switch")
                        .font(.system(size: 19, weight: .medium))
                        .foregroundStyle(ObexTheme.ink)
                    Spacer()
                    Button("Done") { dismiss() }
                        .font(.system(size: 13, weight: .medium))
                        .foregroundStyle(ObexTheme.inkDim)
                        .buttonStyle(.plain)
                }
                .padding(.bottom, 4)

                Text("Revoke cloud accounts & servers straight from this phone — even if your computer is stolen or offline.")
                    .font(.system(size: 13))
                    .foregroundStyle(ObexTheme.inkDim)
                    .padding(.bottom, 4)

                Text("Separate from Protection level, which checks and upgrades keys on your computer.")
                    .font(.system(size: 12))
                    .foregroundStyle(ObexTheme.inkMute)
                    .padding(.bottom, 12)

                if !syncBanner.isEmpty {
                    Text(syncBanner)
                        .font(.system(size: 12))
                        .foregroundStyle(ObexTheme.live)
                        .padding(.bottom, 8)
                }

                ScrollView {
                    VStack(alignment: .leading, spacing: 0) {
                        if playbooks.isEmpty {
                            emptySetupCard
                        } else {
                            ForEach(Array(playbooks.enumerated()), id: \.element.id) { idx, item in
                                if idx > 0 { ObexDivider() }
                                Button { selected = item } label: {
                                    PlaybookDarkRow(item: item, credIds: credIds)
                                }
                                .buttonStyle(.plain)
                            }
                        }
                    }
                }
                .frame(maxHeight: .infinity)
                .padding(.bottom, 12)

                VStack(spacing: 8) {
                    ObexCTAButton(
                        title: "Sync from computer",
                        fill: ObexTheme.ink,
                        foreground: ObexTheme.inkDark
                    ) {
                        Task {
                            let ok = await onSyncFromNode()
                            reload()
                            if ok && !playbooks.isEmpty {
                                syncBanner = "Synced \(playbooks.count) kill-\(playbooks.count == 1 ? "switch" : "switches")"
                            } else if ok {
                                syncBanner = "Connected — no kill-switches created on computer yet"
                            } else {
                                syncBanner = "Offline — showing saved kill-switches"
                            }
                        }
                    }

                    ObexCTAButton(
                        title: "Saved cloud tokens (\(credIds.count))",
                        fill: ObexTheme.surfaceMuted,
                        foreground: ObexTheme.ink
                    ) {
                        showVault = true
                    }
                }
            }
            .padding(.horizontal, 22)
            .padding(.bottom, 22)
        }
        .onAppear {
            reload()
            if playbooks.isEmpty {
                Task {
                    if await onSyncFromNode() { reload() }
                }
            }
        }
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
            PlaybookDetailSheet(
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

    private var emptySetupCard: some View {
        VStack(alignment: .leading, spacing: 10) {
            Text("How to set up (3 quick steps)")
                .font(.system(size: 14, weight: .medium))
                .foregroundStyle(ObexTheme.ink)
            setupStep("1", "Create a kill-switch on your computer", "Run obex playbook scaffold in your terminal to choose which cloud accounts to lock.")
            setupStep("2", "Sync it to this phone", "Tap Sync from computer below to copy it here.")
            setupStep("3", "Lock it with Face ID", "Approve once on this phone so it works even offline.")
        }
        .padding(16)
        .frame(maxWidth: .infinity, alignment: .leading)
        .background(ObexTheme.surfaceMuted)
        .overlay(RoundedRectangle(cornerRadius: 12).stroke(ObexTheme.hairline, lineWidth: 1))
        .clipShape(RoundedRectangle(cornerRadius: 12))
    }

    private func setupStep(_ num: String, _ title: String, _ desc: String) -> some View {
        HStack(alignment: .top, spacing: 10) {
            Text(num)
                .font(.system(size: 12, design: .monospaced))
                .foregroundStyle(ObexTheme.ink)
                .frame(width: 22, height: 22)
                .background(ObexTheme.sheetBg)
                .clipShape(RoundedRectangle(cornerRadius: 10))
            VStack(alignment: .leading, spacing: 2) {
                Text(title)
                    .font(.system(size: 13, weight: .medium))
                    .foregroundStyle(ObexTheme.ink)
                Text(desc)
                    .font(.system(size: 12))
                    .foregroundStyle(ObexTheme.inkDim)
            }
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
        if item.summary.tier == "portal-checklist" { return ("CHECKLIST", ObexTheme.inkDim) }
        let pin = VaultStore.shared.localApprovedSha(playbookId: item.summary.id)
        let armed = ObexCoreBridge.isPlaybookPinned(item.wrapperJSON, pinnedSha: pin)
        if !armed { return ("NEEDS APPROVAL", ObexTheme.warn) }
        let missing = item.summary.requiredCredRefs.filter { !credIds.contains($0) }
        if !missing.isEmpty { return ("NEEDS TOKEN", ObexTheme.warn) }
        return ("READY", ObexTheme.live)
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
            HStack(alignment: .center, spacing: 8) {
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
                Text("›")
                    .font(.system(size: 18))
                    .foregroundStyle(ObexTheme.inkDim)
            }
            let tierLabel = item.summary.tier == "portal-checklist" ? "Manual checklist" : "Runs from phone"
            Text("\(item.summary.scenario.replacingOccurrences(of: "-", with: " "))  ·  \(stepCount) step\(stepCount == 1 ? "" : "s")  ·  \(tierLabel)")
                .font(.system(size: 12, design: .monospaced))
                .foregroundStyle(ObexTheme.inkMute)
        }
        .padding(.vertical, 11)
        .contentShape(Rectangle())
    }
}
