import SwiftUI

enum ActiveSheet: Identifiable {
    case overflow
    case breakGlass
    case vault
    case incidentMode
    case nodeStatus
    case swapReport(SwapReportModel, animate: Bool)
    case asset(InventoryItem)
    case confirmPair(rawURI: String, targetHost: String, pinPrefix: String)

    var id: String {
        switch self {
        case .overflow: return "overflow"
        case .breakGlass: return "breakGlass"
        case .vault: return "vault"
        case .incidentMode: return "incidentMode"
        case .nodeStatus: return "nodeStatus"
        case .swapReport(_, let anim): return "swapReport-\(anim)"
        case .asset(let item): return "asset-\(item.id)"
        case .confirmPair(let uri, _, _): return "confirmPair-\(uri)"
        }
    }
}

struct OverflowMenuSheet: View {
    @Environment(\.dismiss) private var dismiss
    let activeProfile: String
    let isPaired: Bool
    let connectionLabel: String
    let armedPlaybooks: Int
    let totalPlaybooks: Int
    let vaultCount: Int
    let onBreakGlass: () -> Void
    let onVault: () -> Void
    let onCopyAgentBrief: () -> Void
    let onProtectionLevel: () -> Void
    let onRescan: () -> Void
    let onNodeStatus: () -> Void
    let onChangeNode: () -> Void
    let onUnpair: () -> Void

    @State private var armedUnpair = false

    private var killSwitchValue: String {
        if armedPlaybooks > 0 { return "\(armedPlaybooks) ready" }
        if totalPlaybooks > 0 { return "\(totalPlaybooks) saved" }
        return "Not set up"
    }

    var body: some View {
        ObexSheetContainer {
            ScrollView {
                VStack(spacing: 0) {
                    if isPaired {
                        let modeColor = activeProfile == "symmetric-lockdown" ? ObexTheme.ember : ObexTheme.inkDim
                        menuRow("Protection level", value: ObexTheme.profileDisplayName(activeProfile), valueColor: modeColor) {
                            dismiss(); onProtectionLevel()
                        }
                        ObexDivider()
                    }
                    menuRow("Emergency kill-switch", value: killSwitchValue) {
                        dismiss(); onBreakGlass()
                    }
                    ObexDivider()
                    menuRow("Saved cloud tokens", value: "\(vaultCount)") {
                        dismiss(); onVault()
                    }
                    if isPaired {
                        ObexDivider()
                        menuRow("Connection status", value: connectionLabel) {
                            dismiss(); onNodeStatus()
                        }
                        ObexDivider()
                        menuRow("Switch computer") {
                            dismiss(); onChangeNode()
                        }
                        Spacer().frame(height: 10)
                        ObexDivider()
                        menuRow("Rescan computer & code", showChevron: false) {
                            dismiss(); onRescan()
                        }
                        ObexDivider()
                        menuRow("Copy fix list for AI", showChevron: false) {
                            dismiss(); onCopyAgentBrief()
                        }
                        ObexDivider()
                        menuRow(
                            armedUnpair ? "Tap again to disconnect" : "Disconnect computer",
                            titleColor: ObexTheme.ember,
                            showChevron: false
                        ) {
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

    private func menuRow(
        _ title: String,
        value: String = "",
        titleColor: Color = ObexTheme.ink,
        valueColor: Color = ObexTheme.inkDim,
        showChevron: Bool = true,
        action: @escaping () -> Void
    ) -> some View {
        Button(action: action) {
            HStack(spacing: 8) {
                Text(title)
                    .font(.system(size: 16, weight: .medium))
                    .foregroundStyle(titleColor)
                Spacer()
                if !value.isEmpty {
                    Text(value)
                        .font(.system(size: 13))
                        .foregroundStyle(valueColor)
                }
                if showChevron {
                    Text("›")
                        .font(.system(size: 19))
                        .foregroundStyle(ObexTheme.inkDim)
                }
            }
            .frame(maxWidth: .infinity, minHeight: 54, alignment: .leading)
            .contentShape(Rectangle())
        }
        .buttonStyle(.plain)
    }
}

struct IncidentModeSheet: View {
    @Environment(\.dismiss) private var dismiss
    let activeProfile: String
    let items: [InventoryItem]
    let onSelect: (String) -> Void

    private struct LevelOption: Identifiable {
        let id: String
        let title: String
        let subtitle: String
        let accent: Color
        let fillTint: Color
        let lastResort: Bool
    }

    private var options: [LevelOption] {
        let rsaCount = items.filter { InventoryParser.isRsaAlg($0.currentAlg) }.count
        let pubKeyCount = items.filter { InventoryParser.isPublicKeyAlg($0.currentAlg) }.count
        let rsaDesc = rsaCount > 0
            ? "Flags all \(rsaCount) legacy RSA \(rsaCount == 1 ? "key" : "keys") for immediate replacement."
            : "Flags all legacy RSA keys for immediate replacement."
        let pqDesc = pubKeyCount > 0
            ? "Upgrades \(pubKeyCount) older \(pubKeyCount == 1 ? "key" : "keys") to quantum-resistant protection."
            : "Upgrades older keys to quantum-resistant protection."
        return [
            LevelOption(
                id: "pq-hybrid-2026",
                title: "Normal",
                subtitle: "Everyday safety. Replaces old weak keys and keeps modern ones.",
                accent: ObexTheme.ink,
                fillTint: ObexTheme.inkTint,
                lastResort: false
            ),
            LevelOption(
                id: "rsa-evict-2026",
                title: "Replace RSA",
                subtitle: rsaDesc,
                accent: ObexTheme.cool,
                fillTint: ObexTheme.coolTint,
                lastResort: false
            ),
            LevelOption(
                id: "pqc-evict-2026",
                title: "Quantum-ready",
                subtitle: pqDesc,
                accent: ObexTheme.warn,
                fillTint: ObexTheme.warnTint,
                lastResort: false
            ),
            LevelOption(
                id: "symmetric-lockdown",
                title: "Emergency lockdown",
                subtitle: "Use only if all public-key encryption is broken. Locks down to private shared secrets.",
                accent: ObexTheme.ember,
                fillTint: ObexTheme.emberTint,
                lastResort: true
            ),
        ]
    }

    var body: some View {
        ObexSheetContainer {
            VStack(alignment: .leading, spacing: 0) {
                Text("Protection level")
                    .font(.system(size: 19, weight: .medium))
                    .foregroundStyle(ObexTheme.ink)
                    .padding(.bottom, 4)

                Text("Pick how strict Obex should be when checking your keys. Nothing rotates until you confirm.")
                    .font(.system(size: 13))
                    .foregroundStyle(ObexTheme.inkDim)
                    .padding(.bottom, 14)

                ScrollView {
                    VStack(spacing: 10) {
                        ForEach(options) { opt in
                            modeButton(opt)
                        }
                    }
                }
            }
            .padding(.horizontal, 22)
            .padding(.bottom, 22)
        }
    }

    private func modeButton(_ opt: LevelOption) -> some View {
        let active = opt.id == activeProfile
        let strokeColor: Color = opt.lastResort ? ObexTheme.ember : (active ? opt.accent : ObexTheme.hairline)
        let fillColor: Color = opt.lastResort ? ObexTheme.emberTint : (active ? opt.fillTint : ObexTheme.surfaceMuted)
        let dotColor: Color = opt.id == "pq-hybrid-2026" ? ObexTheme.live : opt.accent
        return Button {
            dismiss()
            if !active { onSelect(opt.id) }
        } label: {
            VStack(alignment: .leading, spacing: 6) {
                HStack(spacing: 10) {
                    Circle()
                        .fill(dotColor)
                        .frame(width: 9, height: 9)
                    Text(opt.title)
                        .font(.system(size: 16, weight: .medium))
                        .foregroundStyle(opt.lastResort ? ObexTheme.ember : ObexTheme.ink)
                    Spacer()
                    if active {
                        Text("Active ✓")
                            .font(.system(size: 12, weight: .medium))
                            .foregroundStyle(opt.lastResort ? ObexTheme.ember : opt.accent)
                            .padding(.horizontal, 8)
                            .padding(.vertical, 3)
                            .background(ObexTheme.sheetBg)
                            .clipShape(RoundedRectangle(cornerRadius: 8))
                    } else if opt.lastResort {
                        Text("LAST RESORT ›")
                            .font(.system(size: 11, design: .monospaced))
                            .foregroundStyle(ObexTheme.ember)
                    } else {
                        Text("›")
                            .font(.system(size: 20))
                            .foregroundStyle(ObexTheme.inkDim)
                    }
                }
                Text(opt.subtitle)
                    .font(.system(size: 13))
                    .foregroundStyle(ObexTheme.inkDim)
                    .padding(.leading, 19)
                    .multilineTextAlignment(.leading)
            }
            .frame(maxWidth: .infinity, minHeight: 74, alignment: .leading)
            .padding(.horizontal, 16)
            .padding(.vertical, 14)
            .background(fillColor)
            .overlay(RoundedRectangle(cornerRadius: 12).stroke(strokeColor, lineWidth: (active || opt.lastResort) ? 2 : 1))
            .clipShape(RoundedRectangle(cornerRadius: 12))
            .contentShape(Rectangle())
        }
        .buttonStyle(.plain)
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
                Text("Connection status")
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
                    ObexCTAButton(title: "Reconnect", fill: ObexTheme.ink, foreground: ObexTheme.inkDark, minHeight: 46) {
                        dismiss(); onReconnect()
                    }
                    ObexCTAButton(title: "Switch computer", fill: ObexTheme.surfaceMuted, foreground: ObexTheme.ink, minHeight: 46) {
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
