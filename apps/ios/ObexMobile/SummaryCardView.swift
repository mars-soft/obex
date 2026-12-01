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
        let pct = total > 0 ? CGFloat(safe) / CGFloat(total) : 1.0

        let (singular, plural, verb): (String, String, String) = {
            switch activeKind {
            case .key: return ("key", "keys", "to migrate")
            case .code: return ("code pattern", "code patterns", "to refactor")
            case .setting: return ("setting", "settings", "to harden")
            case nil: return ("item", "items", "to update")
            }
        }()

        let bgLabel: String = {
            if armedPlaybookCount > 0 { return "Break glass (\(armedPlaybookCount) armed)" }
            if playbookCount > 0 { return "Break glass (\(playbookCount))" }
            return "Break glass"
        }()

        VStack(spacing: 0) {
            Text(need > 0 ? "\(need)" : "✓")
                .font(.system(size: 48, weight: .light))
                .foregroundStyle(need > 0 ? ObexTheme.ink : ObexTheme.live)
                .padding(.top, 4)

            Text(need == 0 ? "all \(plural) safe" : "\(need == 1 ? singular : plural) \(verb)")
                .font(.system(size: 14))
                .foregroundStyle(ObexTheme.inkDim)
                .padding(.top, 1)
                .padding(.bottom, 10)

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
                ObexCTAButton(
                    title: bgLabel,
                    fill: armedPlaybookCount > 0 ? ObexTheme.ember : ObexTheme.surfaceMuted,
                    foreground: ObexTheme.ink,
                    minHeight: 48,
                    action: onOpenBreakGlass
                )

                if !autoNeeded.isEmpty {
                    ObexCTAButton(
                        title: "Auto (\(autoNeeded.count))",
                        fill: ObexTheme.surfaceMuted,
                        foreground: ObexTheme.ink,
                        minHeight: 48
                    ) {
                        onRotateAuto(autoNeeded.map { $0.id })
                    }
                } else {
                    ObexCTAButton(
                        title: "Agent brief",
                        fill: ObexTheme.surfaceMuted,
                        foreground: ObexTheme.ink,
                        minHeight: 48,
                        action: onCopyAgentBrief
                    )
                }
            }
            .padding(.bottom, 10)
        }
    }
}
