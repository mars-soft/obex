import SwiftUI

struct SummaryCardView: View {
    let items: [InventoryItem]
    let activeKind: AssetKind?
    let playbookCount: Int
    let armedPlaybookCount: Int
    let onRotateAuto: ([String]) -> Void
    let onOpenBreakGlass: () -> Void
    let onCopyAgentBrief: () -> Void

    var body: some View {
        let scoped = activeKind == nil ? items : items.filter { $0.kind == activeKind }
        let total = scoped.count
        let safe = scoped.filter { !$0.needsAction }.count
        let need = total - safe
        let autoAll = scoped.filter { $0.canAutoRotate }
        let autoNeeded = autoAll.filter { $0.needsAction }
        let vendorCount = scoped.filter { $0.isVendorOrUnsupported }.count
        let migrateNeeded = scoped.filter { $0.needsAction && !$0.canAutoRotate && !$0.isVendorOrUnsupported }.count
        let totalRotatable = items.filter { $0.canAutoRotate }.count
        let pct = total > 0 ? CGFloat(safe) / CGFloat(total) : 1.0

        let (singular, plural, verb): (String, String, String) = {
            switch activeKind {
            case .key: return ("key", "keys", "to update")
            case .code: return ("code reference", "code references", "to update")
            case .setting: return ("setting", "settings", "to update")
            case nil: return ("item", "items", "to update")
            }
        }()

        let breakdownText: String = {
            var parts: [String] = []
            if !autoAll.isEmpty { parts.append("\(autoAll.count) one-tap") }
            if migrateNeeded > 0 { parts.append("\(migrateNeeded) migrate") }
            if vendorCount > 0 { parts.append("\(vendorCount) vendor") }
            return parts.joined(separator: "  ·  ")
        }()

        let bgLabel = totalRotatable > 0 ? "Break glass (\(totalRotatable))" : (armedPlaybookCount > 0 ? "Break glass (\(armedPlaybookCount))" : "Break glass")
        let showBreakdown = !breakdownText.isEmpty && (activeKind == nil || activeKind == .key)

        VStack(spacing: 0) {
            Text(need > 0 ? "\(need)" : "✓")
                .font(.system(size: 48, weight: .light))
                .foregroundStyle(need > 0 ? ObexTheme.ink : ObexTheme.live)
                .padding(.top, 2)

            Text(need == 0 ? "all \(plural) safe" : "\(need == 1 ? singular : plural) \(verb)")
                .font(.system(size: 14))
                .foregroundStyle(ObexTheme.inkDim)
                .padding(.top, 1)
                .padding(.bottom, showBreakdown ? 4 : 10)

            if showBreakdown {
                Text(breakdownText)
                    .font(.system(size: 12))
                    .foregroundStyle(ObexTheme.inkMute)
                    .padding(.bottom, 8)
            }

            HStack {
                Text("\(safe) of \(total) safe")
                    .font(.system(size: 12, design: .monospaced))
                    .foregroundStyle(ObexTheme.inkMute)
                Spacer()
            }
            .padding(.bottom, 6)

            GeometryReader { geo in
                ZStack(alignment: .leading) {
                    Rectangle().fill(ObexTheme.hairline)
                    Rectangle()
                        .fill(need == 0 ? ObexTheme.live : ObexTheme.ink)
                        .frame(width: max(geo.size.width * min(max(pct, 0.005), 1.0), 2))
                }
            }
            .frame(height: 2)
            .padding(.bottom, 8)

            HStack(spacing: 12) {
                Label("One-tap", systemImage: "arrow.triangle.2.circlepath")
                    .foregroundStyle(ObexTheme.warn)
                Label("Migrate", systemImage: "chevron.left.forwardslash.chevron.right")
                    .foregroundStyle(ObexTheme.cool)
                Label("Vendor/unsupported", systemImage: "nosign")
                    .foregroundStyle(ObexTheme.ember)
            }
            .font(.system(size: 11))
            .padding(.bottom, 10)

            HStack(spacing: 8) {
                if !autoNeeded.isEmpty {
                    let n = autoNeeded.count
                    ObexCTAButton(
                        title: n == 1 ? "Upgrade 1 key" : "Upgrade \(n) keys",
                        fill: ObexTheme.ink,
                        foreground: ObexTheme.inkDark,
                        minHeight: 48
                    ) {
                        onRotateAuto(autoNeeded.map { $0.id })
                    }
                } else if migrateNeeded > 0 {
                    ObexCTAButton(
                        title: "Copy fix list",
                        fill: ObexTheme.surfaceMuted,
                        foreground: ObexTheme.ink,
                        minHeight: 48,
                        action: onCopyAgentBrief
                    )
                }

                ObexCTAButton(
                    title: bgLabel,
                    fill: (totalRotatable > 0 || armedPlaybookCount > 0) ? ObexTheme.ember : ObexTheme.surfaceMuted,
                    foreground: ObexTheme.ink,
                    minHeight: 48,
                    action: onOpenBreakGlass
                )
            }
            .padding(.bottom, 10)
        }
    }
}
