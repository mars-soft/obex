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
        let autoNeeded = scoped.filter { $0.needsAction && $0.canAutoRotate }
        let codeNeeded = scoped.filter { $0.needsAction && $0.kind == .code }.count
        let manualNeeded = max(need - autoNeeded.count - codeNeeded, 0)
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
            var parts = ["\(autoNeeded.count) one-tap"]
            if codeNeeded > 0 { parts.append("\(codeNeeded) code") }
            if manualNeeded > 0 { parts.append("\(manualNeeded) manual") }
            return parts.joined(separator: "  ·  ")
        }()

        let ksLabel = armedPlaybookCount > 0 ? "Kill-switch (\(armedPlaybookCount))" : "Kill-switch"

        let showBreakdown = need > 0 && (activeKind == nil || activeKind == .key)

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
            .padding(.bottom, 12)

            HStack(spacing: 8) {
                if !autoNeeded.isEmpty {
                    let n = autoNeeded.count
                    ObexCTAButton(
                        title: n == 1 ? "Rotate 1 key" : "Rotate \(n) keys",
                        fill: ObexTheme.ink,
                        foreground: ObexTheme.inkDark,
                        minHeight: 48
                    ) {
                        onRotateAuto(autoNeeded.map { $0.id })
                    }
                } else if need > 0 {
                    ObexCTAButton(
                        title: "Copy fix list",
                        fill: ObexTheme.surfaceMuted,
                        foreground: ObexTheme.ink,
                        minHeight: 48,
                        action: onCopyAgentBrief
                    )
                }

                ObexCTAButton(
                    title: ksLabel,
                    fill: armedPlaybookCount > 0 ? ObexTheme.ember : ObexTheme.surfaceMuted,
                    foreground: ObexTheme.ink,
                    minHeight: 48,
                    action: onOpenBreakGlass
                )
            }
            .padding(.bottom, 10)
        }
    }
}
