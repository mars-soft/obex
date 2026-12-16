import SwiftUI

struct AssetSheetView: View {
    @Environment(\.dismiss) private var dismiss
    let item: InventoryItem
    let onRotate: ([String], Bool, Bool, String?) -> Void
    let onCopyPath: (String) -> Void

    @State private var copiedLabel = ""
    @State private var notesExpanded = false
    @State private var selectedAlg: String = ""

    init(
        item: InventoryItem,
        onRotate: @escaping ([String], Bool, Bool, String?) -> Void,
        onCopyPath: @escaping (String) -> Void
    ) {
        self.item = item
        self.onRotate = onRotate
        self.onCopyPath = onCopyPath
        let initial = item.targetAlgs.first(where: { t in
            item.targetAlg.map { t.caseInsensitiveCompare($0) == .orderedSame } ?? false
        })
            ?? item.targetAlgs.first(where: { $0.caseInsensitiveCompare(item.currentAlg) == .orderedSame })
            ?? item.targetAlgs.first
            ?? ""
        _selectedAlg = State(initialValue: initial)
    }

    private var kindLabel: String {
        switch item.kind {
        case .key: return "Key"
        case .code: return "Code finding"
        case .setting: return "Setting"
        }
    }

    private var activeTargetAlg: String? {
        if item.targetAlgs.count > 1 && !selectedAlg.isEmpty {
            return selectedAlg
        }
        return item.targetAlg
    }

    private var algText: String {
        let cur = ObexTheme.formatAlg(item.currentAlg)
        if let target = activeTargetAlg, target.caseInsensitiveCompare(item.currentAlg) != .orderedSame {
            return "\(cur) → \(ObexTheme.formatAlg(target))"
        }
        return cur
    }

    private var retirePolicyLabel: String {
        switch item.retirePolicy.lowercased() {
        case "reencrypt": return "Hold old key decrypt-only until DB re-encryption sweep"
        case "immediate": return "Immediate retirement on swap"
        case "": return ""
        default:
            if item.graceSeconds > 0 {
                return "1x TTL grace (\(formatGraceSeconds(item.graceSeconds)))"
            }
            return "1x TTL grace (24h)"
        }
    }

    private func formatGraceSeconds(_ secs: Int) -> String {
        if secs % 86400 == 0 { return "\(secs / 86400)d" }
        if secs % 3600 == 0 { return "\(secs / 3600)h" }
        if secs % 60 == 0 { return "\(secs / 60)m" }
        return "\(secs)s"
    }

    private var whereValue: String {
        let base = item.whereLabel()
        if item.usedBy.isEmpty || item.usedBy.caseInsensitiveCompare(base) == .orderedSame { return base }
        if item.usedBy.lowercased().contains(base.lowercased()) { return item.usedBy }
        return "\(base)  ·  \(item.usedBy)"
    }

    private var rotationLabel: String {
        if item.isVendorOrUnsupported {
            return "Unsupported / vendor-owned — controlled by \(item.issuer) (cannot be rotated by Obex)"
        }
        switch item.rotation {
        case .auto: return "One-tap rotation via \(item.connector.isEmpty ? "Obex" : item.connector)"
        case .guided: return "Migration required — update via \(item.issuer)"
        case .vendor: return "Unsupported / vendor-owned — controlled by \(item.issuer)"
        case .manual: return item.kind == .code ? "Manual code refactor required" : "Manual migration required"
        }
    }

    var body: some View {
        ObexSheetContainer {
            VStack(spacing: 0) {
                ScrollView {
                    VStack(alignment: .leading, spacing: 0) {
                        Text(item.label)
                            .font(.system(size: 18, weight: .medium))
                            .foregroundStyle(ObexTheme.ink)

                        HStack(spacing: 10) {
                            Text("\(kindLabel) · \(item.issuer)")
                                .font(.system(size: 12, design: .monospaced))
                                .foregroundStyle(ObexTheme.inkDim)
                                .padding(.horizontal, 8)
                                .padding(.vertical, 3)
                                .background(ObexTheme.surfaceMuted)
                                .clipShape(RoundedRectangle(cornerRadius: 8))

                            Text(algText)
                                .font(.system(size: 12, design: .monospaced))
                                .foregroundStyle(item.needsAction ? ObexTheme.warn : ObexTheme.live)
                        }
                        .padding(.top, 6)
                        .padding(.bottom, 12)

                        if !item.purpose.isEmpty {
                            fieldRow(title: "Details", value: item.purpose, mono: false)
                        }
                        fieldRow(title: "Where", value: whereValue, mono: false)

                        if item.kind == .code && !item.files.isEmpty {
                            copyableFilesSection
                        } else if !item.location.isEmpty {
                            copyableLocationSection
                        }

                        fieldRow(title: "Rotation", value: rotationLabel, mono: false)

                        if !retirePolicyLabel.isEmpty {
                            fieldRow(title: "Retire policy", value: retirePolicyLabel, mono: false)
                        }

                        if item.canAutoRotate && item.targetAlgs.count > 1 {
                            protocolPickerSection
                        }

                        if !item.impact.isEmpty {
                            fieldRow(title: "What happens", value: item.impact, mono: false)
                        }

                        if !item.sourceNotes.isEmpty {
                            ObexDivider()
                            Button {
                                notesExpanded.toggle()
                            } label: {
                                Text(notesExpanded ? "Source notes  ⌄" : "Source notes  ›")
                                    .font(.system(size: 12, weight: .medium))
                                    .foregroundStyle(ObexTheme.inkDim)
                                    .frame(maxWidth: .infinity, alignment: .leading)
                                    .padding(.vertical, 10)
                            }
                            .buttonStyle(.plain)

                            if notesExpanded {
                                Text(item.sourceNotes)
                                    .font(.system(size: 12))
                                    .foregroundStyle(ObexTheme.inkMute)
                                    .padding(.bottom, 10)
                            }
                        }
                    }
                    .padding(.horizontal, 24)
                }

                VStack(spacing: 6) {
                    if item.canAutoRotate {
                        let chosen = (item.targetAlgs.count > 1 && !selectedAlg.isEmpty) ? selectedAlg : nil
                        let forceAll = !item.needsAction || chosen != nil
                        let ctaTitle: String = {
                            if let c = chosen, c.caseInsensitiveCompare(item.currentAlg) != .orderedSame {
                                return "Rotate to \(ObexTheme.formatAlg(c))"
                            }
                            return "Rotate key"
                        }()
                        ObexCTAButton(
                            title: ctaTitle,
                            fill: ObexTheme.ink,
                            foreground: ObexTheme.inkDark
                        ) {
                            dismiss()
                            onRotate([item.id], false, forceAll, chosen)
                        }

                        Button("Test first (dry run)") {
                            dismiss()
                            onRotate([item.id], true, forceAll, chosen)
                        }
                        .font(.system(size: 14, weight: .medium))
                        .foregroundStyle(ObexTheme.inkDim)
                        .frame(maxWidth: .infinity, minHeight: 44)
                        .buttonStyle(.plain)
                    } else {
                        ObexCTAButton(
                            title: item.kind == .code ? "Copy all file paths" : "Copy steps",
                            fill: ObexTheme.surfaceMuted,
                            foreground: ObexTheme.ink
                        ) {
                            let payload: String
                            if item.kind == .code {
                                payload = (item.absFiles.isEmpty ? item.files : item.absFiles).joined(separator: "\n")
                            } else {
                                var parts = ["\(item.label) (\(item.whereLabel()))"]
                                if !item.absPath.isEmpty { parts.append(item.absPath) }
                                if !item.impact.isEmpty { parts.append(item.impact) }
                                payload = parts.joined(separator: "\n")
                            }
                            onCopyPath(payload)
                            dismiss()
                        }
                    }
                }
                .padding(.horizontal, 24)
                .padding(.top, 12)
                .padding(.bottom, 22)
            }
        }
    }

    private var protocolPickerSection: some View {
        VStack(alignment: .leading, spacing: 8) {
            ObexDivider()
            Text("Target protocol")
                .font(.system(size: 11))
                .foregroundStyle(ObexTheme.inkMute)
                .padding(.top, 9)
            ScrollView(.horizontal, showsIndicators: false) {
                HStack(spacing: 6) {
                    ForEach(item.targetAlgs, id: \.self) { alg in
                        let active = alg.caseInsensitiveCompare(selectedAlg) == .orderedSame
                        Button {
                            selectedAlg = alg
                        } label: {
                            Text(ObexTheme.formatAlg(alg))
                                .font(.system(size: 12, design: .monospaced))
                                .foregroundStyle(active ? ObexTheme.inkDark : ObexTheme.inkDim)
                                .padding(.horizontal, 11)
                                .padding(.vertical, 7)
                                .background(active ? ObexTheme.ink : ObexTheme.surfaceMuted)
                                .clipShape(RoundedRectangle(cornerRadius: 8))
                        }
                        .buttonStyle(ObexPressButtonStyle())
                    }
                }
            }
            .padding(.bottom, 9)
        }
    }

    private func fieldRow(title: String, value: String, mono: Bool) -> some View {
        VStack(alignment: .leading, spacing: 3) {
            ObexDivider()
            Text(title)
                .font(.system(size: 11))
                .foregroundStyle(ObexTheme.inkMute)
                .padding(.top, 9)
            Text(value)
                .font(mono ? .system(size: 12, design: .monospaced) : .system(size: 14))
                .foregroundStyle(ObexTheme.ink)
                .padding(.bottom, 9)
        }
    }

    private var copyableFilesSection: some View {
        let shown = Array(item.files.prefix(10))
        return VStack(alignment: .leading, spacing: 4) {
            ObexDivider()
            Text(copiedLabel.isEmpty ? "Files (\(item.files.count)) · tap any path to copy" : copiedLabel)
                .font(.system(size: 11))
                .foregroundStyle(copiedLabel.isEmpty ? ObexTheme.inkMute : ObexTheme.live)
                .padding(.top, 9)
            ForEach(Array(shown.enumerated()), id: \.offset) { idx, displayPath in
                let full = idx < item.absFiles.count && !item.absFiles[idx].isEmpty ? item.absFiles[idx] : displayPath
                Button {
                    onCopyPath(full)
                    copiedLabel = "Copied \(displayPath)"
                } label: {
                    Text(displayPath)
                        .font(.system(size: 12, design: .monospaced))
                        .foregroundStyle(ObexTheme.ink)
                        .frame(maxWidth: .infinity, alignment: .leading)
                        .padding(.vertical, 5)
                }
                .buttonStyle(.plain)
            }
            if item.files.count > shown.count {
                Text("+\(item.files.count - shown.count) more")
                    .font(.system(size: 11, design: .monospaced))
                    .foregroundStyle(ObexTheme.inkMute)
                    .padding(.bottom, 9)
            }
        }
    }

    private var copyableLocationSection: some View {
        let copyVal = item.absPath.isEmpty ? item.location : item.absPath
        return VStack(alignment: .leading, spacing: 3) {
            ObexDivider()
            Button {
                onCopyPath(copyVal)
                copiedLabel = "Copied full path"
            } label: {
                VStack(alignment: .leading, spacing: 3) {
                    Text(copiedLabel.isEmpty ? "Location (tap to copy)" : copiedLabel)
                        .font(.system(size: 11))
                        .foregroundStyle(copiedLabel.isEmpty ? ObexTheme.inkMute : ObexTheme.live)
                    Text(item.location)
                        .font(.system(size: 12, design: .monospaced))
                        .foregroundStyle(ObexTheme.ink)
                }
                .frame(maxWidth: .infinity, alignment: .leading)
                .padding(.vertical, 9)
            }
            .buttonStyle(.plain)
        }
    }
}
