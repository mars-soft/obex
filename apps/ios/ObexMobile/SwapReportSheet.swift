import SwiftUI

struct SwapResultRowModel: Identifiable {
    let id: String
    let assetId: String
    let assetName: String
    let status: String
    let beforeAlg: String
    let afterAlg: String
    let newKeyId: String
    let retireMode: String
    let detail: String
    let error: String
}

struct SwapReportModel {
    let profileName: String
    let dryRun: Bool
    let succeeded: Int
    let failed: Int
    let skipped: Int
    let elapsedLabel: String
    let results: [SwapResultRowModel]

    static func parse(_ data: [String: Any]) -> SwapReportModel {
        let rawResults = data["results"] as? [[String: Any]] ?? []
        let rows: [SwapResultRowModel] = rawResults.enumerated().compactMap { idx, r in
            let st = r["status"] as? String ?? ""
            if st == "skipped" { return nil }
            let aid = r["assetId"] as? String ?? "row-\(idx)"
            return SwapResultRowModel(
                id: "\(aid)-\(idx)",
                assetId: aid,
                assetName: r["assetName"] as? String ?? aid,
                status: st,
                beforeAlg: r["beforeAlg"] as? String ?? "",
                afterAlg: r["afterAlg"] as? String ?? "",
                newKeyId: r["newKeyId"] as? String ?? "",
                retireMode: r["retireMode"] as? String ?? "",
                detail: r["detail"] as? String ?? "",
                error: r["error"] as? String ?? ""
            )
        }
        return SwapReportModel(
            profileName: data["profileName"] as? String ?? "",
            dryRun: data["dryRun"] as? Bool ?? false,
            succeeded: data["succeeded"] as? Int ?? 0,
            failed: data["failed"] as? Int ?? 0,
            skipped: data["skipped"] as? Int ?? 0,
            elapsedLabel: formatElapsed(started: data["startedAt"] as? String ?? "", completed: data["completedAt"] as? String ?? ""),
            results: rows
        )
    }

    private static func formatElapsed(started: String, completed: String) -> String {
        guard !started.isEmpty, !completed.isEmpty else { return "" }
        let fmt = ISO8601DateFormatter()
        fmt.formatOptions = [.withInternetDateTime, .withFractionalSeconds]
        let alt = ISO8601DateFormatter()
        guard let s = fmt.date(from: started) ?? alt.date(from: started),
              let e = fmt.date(from: completed) ?? alt.date(from: completed) else { return "" }
        let ms = max(Int(e.timeIntervalSince(s) * 1000.0), 1)
        return ms < 1000 ? "verified in \(ms)ms" : String(format: "verified in %.1fs", Double(ms) / 1000.0)
    }
}

struct SwapReportSheet: View {
    @Environment(\.dismiss) private var dismiss
    let report: SwapReportModel
    let animate: Bool
    let onRotateTested: ([String]) -> Void

    @State private var revealed = false

    private var titleText: String {
        if report.dryRun && report.failed == 0 { return "\(report.succeeded) ready to rotate" }
        if report.dryRun { return "\(report.failed) test failed" }
        if report.failed > 0 && report.succeeded == 0 { return "\(report.failed) failed" }
        if report.failed > 0 { return "\(report.succeeded) rotated · \(report.failed) failed" }
        return "\(report.succeeded) rotated & verified"
    }

    private var subtitleText: String {
        var parts: [String] = []
        if report.dryRun { parts.append("Test run") }
        parts.append(ObexTheme.profileDisplayName(report.profileName))
        if !report.elapsedLabel.isEmpty { parts.append(report.elapsedLabel) }
        if report.skipped > 0 { parts.append("\(report.skipped) skipped") }
        return parts.joined(separator: " · ")
    }

    var body: some View {
        let passedIds = report.results.filter { $0.status == "ok" }.map(\.assetId)
        ObexSheetContainer {
            VStack(alignment: .leading, spacing: 0) {
                HStack {
                    Text(titleText)
                        .font(.system(size: 19, weight: .medium))
                        .foregroundStyle(report.failed > 0 ? ObexTheme.ember : ObexTheme.ink)
                    Spacer()
                    Button("Done") { dismiss() }
                        .font(.system(size: 13, weight: .medium))
                        .foregroundStyle(ObexTheme.inkDim)
                        .buttonStyle(.plain)
                }

                Text(subtitleText)
                    .font(.system(size: 13))
                    .foregroundStyle(ObexTheme.inkMute)
                    .padding(.top, 4)
                    .padding(.bottom, 14)

                ScrollView {
                    VStack(alignment: .leading, spacing: 0) {
                        if report.results.isEmpty {
                            Text("No automated items ran")
                                .font(.system(size: 14))
                                .foregroundStyle(ObexTheme.inkMute)
                                .padding(.vertical, 8)
                        } else {
                            ForEach(Array(report.results.enumerated()), id: \.element.id) { idx, row in
                                if idx > 0 { ObexDivider() }
                                resultRow(row)
                            }
                        }
                    }
                }
                .frame(maxHeight: .infinity)

                if report.dryRun && report.failed == 0 && !passedIds.isEmpty {
                    ObexCTAButton(
                        title: passedIds.count == 1 ? "Rotate key" : "Rotate \(passedIds.count) keys",
                        fill: ObexTheme.ink,
                        foreground: ObexTheme.inkDark
                    ) {
                        dismiss()
                        onRotateTested(passedIds)
                    }
                    .padding(.top, 14)
                }
            }
            .padding(.horizontal, 24)
            .padding(.bottom, 24)
        }
        .onAppear {
            if !animate || report.dryRun {
                revealed = true
            } else {
                revealed = false
                Task {
                    try? await Task.sleep(nanoseconds: 480_000_000)
                    withAnimation(.easeInOut(duration: 0.22)) { revealed = true }
                }
            }
        }
    }

    private func resultRow(_ row: SwapResultRowModel) -> some View {
        let ok = row.status == "ok"
        let sameAlg = row.beforeAlg.caseInsensitiveCompare(row.afterAlg) == .orderedSame
        let beforeLabel = ObexTheme.formatAlg(row.beforeAlg)
        let afterLabel = ObexTheme.formatAlg(row.afterAlg)
        let algLine = (sameAlg && !report.dryRun && ok)
            ? "\(beforeLabel) → \(afterLabel) (fresh keypair)"
            : "\(beforeLabel) → \(afterLabel)"

        return VStack(alignment: .leading, spacing: 4) {
            HStack(alignment: .center, spacing: 8) {
                Text(row.assetName)
                    .font(.system(size: 15, weight: .medium))
                    .foregroundStyle(ObexTheme.ink)
                Spacer()
                badgeView(ok: ok, sameAlg: sameAlg)
            }

            Text(ok ? algLine : (row.error.isEmpty ? row.detail : row.error))
                .font(.system(size: 12, design: .monospaced))
                .foregroundStyle(ok ? ObexTheme.inkDim : ObexTheme.ember)

            if ok {
                if !row.newKeyId.isEmpty {
                    Text("New key ID: \(row.newKeyId)")
                        .font(.system(size: 11, design: .monospaced))
                        .foregroundStyle(ObexTheme.inkMute)
                }
                Text(stepsSummaryText(for: row))
                    .font(.system(size: 11))
                    .foregroundStyle(ObexTheme.live)
                if !row.detail.isEmpty && !report.dryRun {
                    Text(row.detail)
                        .font(.system(size: 11))
                        .foregroundStyle(ObexTheme.inkMute)
                }
            }
        }
        .padding(.vertical, 12)
    }

    private func stepsSummaryText(for row: SwapResultRowModel) -> String {
        if report.dryRun {
            return "Preflight check passed · no files changed"
        }
        switch row.retireMode.lowercased() {
        case "immediate":
            return "Staged → Canary verified → Promoted → Old key revoked immediately"
        case "reencrypt":
            return "Staged → Canary verified → Promoted → Old key kept until DB re-encrypt"
        case "ttl":
            return "Staged → Canary verified → Promoted → Old key kept for TTL grace"
        case "retired":
            return "Staged → Canary verified → Promoted → Old key retired"
        default:
            break
        }
        let tail = (row.detail.components(separatedBy: " -> ").last ?? row.detail).lowercased()
        if tail.contains("immediately") {
            return "Staged → Canary verified → Promoted → Old key revoked immediately"
        }
        if tail.contains("re-encryption") || tail.contains("until confirmed") {
            return "Staged → Canary verified → Promoted → Old key kept until DB re-encrypt"
        }
        if tail.contains("ttl grace") || tail.contains("verify-only") || tail.contains("decrypt-only") {
            return "Staged → Canary verified → Promoted → Old key kept for TTL grace"
        }
        return "Staged → Canary verified → Promoted → Old key retired"
    }

    @ViewBuilder
    private func badgeView(ok: Bool, sameAlg: Bool) -> some View {
        let (label, fg, bg): (String, Color, Color) = {
            if !ok { return ("! Failed", ObexTheme.ember, ObexTheme.emberTint) }
            if report.dryRun { return ("✓ Ready", ObexTheme.live, ObexTheme.surfaceMuted) }
            if !revealed {
                return sameAlg
                    ? ("● Checking…", ObexTheme.inkDim, ObexTheme.surfaceMuted)
                    : ("● Upgrading…", ObexTheme.ember, ObexTheme.emberTint)
            }
            return ("✓ Verified", ObexTheme.live, ObexTheme.surfaceMuted)
        }()
        Text(label)
            .font(.system(size: 11, design: .monospaced))
            .foregroundStyle(fg)
            .padding(.horizontal, 8)
            .padding(.vertical, 4)
            .background(bg)
            .clipShape(RoundedRectangle(cornerRadius: 8))
    }
}
