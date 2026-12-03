import SwiftUI

enum ActiveSheet: Identifiable {
    case overflow
    case breakGlass
    case vault
    case incidentMode
    case nodeStatus
    case asset(InventoryItem)
    case confirmPair(rawURI: String, targetHost: String, pinPrefix: String)

    var id: String {
        switch self {
        case .overflow: return "overflow"
        case .breakGlass: return "breakGlass"
        case .vault: return "vault"
        case .incidentMode: return "incidentMode"
        case .nodeStatus: return "nodeStatus"
        case .asset(let item): return "asset-\(item.id)"
        case .confirmPair(let uri, _, _): return "confirmPair-\(uri)"
        }
    }
}

struct OverflowMenuSheet: View {
    @Environment(\.dismiss) private var dismiss
    let activeProfile: String
    let isPaired: Bool
    let onBreakGlass: () -> Void
    let onVault: () -> Void
    let onCopyAgentBrief: () -> Void
    let onIncidentMode: () -> Void
    let onRescan: () -> Void
    let onNodeStatus: () -> Void
    let onChangeNode: () -> Void
    let onUnpair: () -> Void

    @State private var armedUnpair = false

    var body: some View {
        ObexSheetContainer {
            ScrollView {
                VStack(spacing: 0) {
                    menuRow("Break glass playbooks", color: ObexTheme.ember) {
                        dismiss(); onBreakGlass()
                    }
                    ObexDivider()
                    menuRow("Phone token vault", color: ObexTheme.ink) {
                        dismiss(); onVault()
                    }
                    if isPaired {
                        ObexDivider()
                        menuRow("Copy agent brief", color: ObexTheme.ink) {
                            dismiss(); onCopyAgentBrief()
                        }
                        ObexDivider()
                        let modeLabel = activeProfile == "pq-hybrid-2026"
                            ? "Incident mode (Standard)"
                            : "Incident mode · \(ObexTheme.profileDisplayName(activeProfile))"
                        menuRow(modeLabel, color: activeProfile == "pq-hybrid-2026" ? ObexTheme.ink : ObexTheme.ember) {
                            dismiss(); onIncidentMode()
                        }
                        ObexDivider()
                        menuRow("Rescan keys & fleet", color: ObexTheme.ink) {
                            dismiss(); onRescan()
                        }
                        ObexDivider()
                        menuRow("Node status", color: ObexTheme.ink) {
                            dismiss(); onNodeStatus()
                        }
                        ObexDivider()
                        menuRow("Change / re-pair node", color: ObexTheme.ink) {
                            dismiss(); onChangeNode()
                        }
                        ObexDivider()
                        menuRow(armedUnpair ? "Tap again to unpair" : "Unpair node", color: ObexTheme.ember) {
                            if !armedUnpair {
                                armedUnpair = true
                            } else {
                                dismiss()
                                onUnpair()
                            }
                        }
                    }
                }
                .padding(.horizontal, 24)
                .padding(.bottom, 24)
            }
        }
    }

    private func menuRow(_ title: String, color: Color, action: @escaping () -> Void) -> some View {
        Button(action: action) {
            Text(title)
                .font(.system(size: 16, weight: .medium))
                .foregroundStyle(color)
                .frame(maxWidth: .infinity, minHeight: 52, alignment: .leading)
                .contentShape(Rectangle())
        }
        .buttonStyle(.plain)
    }
}

struct IncidentModeSheet: View {
    @Environment(\.dismiss) private var dismiss
    let activeProfile: String
    let onSelect: (String) -> Void

    private let profiles = ["pq-hybrid-2026", "rsa-evict-2026", "pqc-evict-2026", "symmetric-lockdown"]

    var body: some View {
        ObexSheetContainer {
            VStack(alignment: .leading, spacing: 0) {
                Text("Incident mode")
                    .font(.system(size: 17, weight: .medium))
                    .foregroundStyle(ObexTheme.ink)
                    .padding(.bottom, 12)

                ForEach(Array(profiles.enumerated()), id: \.element) { idx, pid in
                    if idx > 0 { ObexDivider() }
                    let active = pid == activeProfile
                    Button {
                        dismiss()
                        onSelect(pid)
                    } label: {
                        HStack(alignment: .top) {
                            VStack(alignment: .leading, spacing: 4) {
                                Text(ObexTheme.profileDisplayName(pid))
                                    .font(.system(size: 15, weight: .medium))
                                    .foregroundStyle(active ? (pid == "pq-hybrid-2026" ? ObexTheme.live : ObexTheme.ember) : ObexTheme.ink)
                                Text(ObexTheme.profileRuleHint(pid))
                                    .font(.system(size: 12))
                                    .foregroundStyle(ObexTheme.inkMute)
                            }
                            Spacer()
                            if active {
                                Text("✓")
                                    .font(.system(size: 15, weight: .medium))
                                    .foregroundStyle(pid == "pq-hybrid-2026" ? ObexTheme.live : ObexTheme.ember)
                            }
                        }
                        .padding(.vertical, 12)
                        .contentShape(Rectangle())
                    }
                    .buttonStyle(.plain)
                }

                Spacer(minLength: 16)
            }
            .padding(.horizontal, 24)
            .padding(.bottom, 24)
        }
    }
}

struct NodeStatusSheet: View {
    @Environment(\.dismiss) private var dismiss
    let rows: [(String, String)]
    let onReconnect: () -> Void
    let onChangeNode: () -> Void

    var body: some View {
        ObexSheetContainer {
            VStack(alignment: .leading, spacing: 0) {
                Text("Node status")
                    .font(.system(size: 17, weight: .medium))
                    .foregroundStyle(ObexTheme.ink)
                    .padding(.bottom, 12)

                ScrollView {
                    VStack(alignment: .leading, spacing: 0) {
                        ForEach(Array(rows.enumerated()), id: \.offset) { idx, row in
                            if idx > 0 { ObexDivider() }
                            VStack(alignment: .leading, spacing: 3) {
                                Text(row.0)
                                    .font(.system(size: 12))
                                    .foregroundStyle(ObexTheme.inkMute)
                                Text(row.1)
                                    .font(.system(size: 13, design: .monospaced))
                                    .foregroundStyle(row.0 == "Error" ? ObexTheme.ember : ObexTheme.ink)
                            }
                            .padding(.vertical, 9)
                        }
                    }
                }

                HStack(spacing: 8) {
                    ObexCTAButton(title: "Reconnect", fill: ObexTheme.surfaceMuted, foreground: ObexTheme.ink, minHeight: 46) {
                        dismiss(); onReconnect()
                    }
                    ObexCTAButton(title: "Change node", fill: ObexTheme.surfaceMuted, foreground: ObexTheme.ink, minHeight: 46) {
                        dismiss(); onChangeNode()
                    }
                }
                .padding(.top, 14)
            }
            .padding(.horizontal, 24)
            .padding(.bottom, 24)
        }
    }
}

struct PairConfirmSheet: View {
    @Environment(\.dismiss) private var dismiss
    let currentHost: String
    let currentPinPrefix: String
    let targetHost: String
    let pinPrefix: String
    let onConfirm: () -> Void

    var body: some View {
        let rows: [(String, String)] = [
            ("Current node", "\(currentHost)\nsha256:\(currentPinPrefix)…"),
            ("New node", "\(targetHost)\nsha256:\(pinPrefix)…"),
        ]
        ObexSheetContainer {
            VStack(alignment: .leading, spacing: 0) {
                Text("Replace paired node?")
                    .font(.system(size: 17, weight: .medium))
                    .foregroundStyle(ObexTheme.ink)
                    .padding(.bottom, 6)

                Text("This link wants to replace your connected Obex node. Only continue if you generated it on your own machine.")
                    .font(.system(size: 13))
                    .foregroundStyle(ObexTheme.inkDim)
                    .padding(.bottom, 12)

                ForEach(Array(rows.enumerated()), id: \.offset) { idx, row in
                    if idx > 0 { ObexDivider() }
                    VStack(alignment: .leading, spacing: 3) {
                        Text(row.0)
                            .font(.system(size: 12))
                            .foregroundStyle(ObexTheme.inkMute)
                        Text(row.1)
                            .font(.system(size: 13, design: .monospaced))
                            .foregroundStyle(row.0 == "New node" ? ObexTheme.warn : ObexTheme.ink)
                    }
                    .padding(.vertical, 8)
                }

                HStack(spacing: 8) {
                    ObexCTAButton(title: "Cancel", fill: ObexTheme.surfaceMuted, foreground: ObexTheme.ink, minHeight: 46) {
                        dismiss()
                    }
                    ObexCTAButton(title: "Replace node", fill: ObexTheme.ember, foreground: ObexTheme.ink, minHeight: 46) {
                        dismiss()
                        onConfirm()
                    }
                }
                .padding(.top, 16)
            }
            .padding(.horizontal, 24)
            .padding(.bottom, 24)
        }
    }
}
