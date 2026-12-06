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
    @State private var runResultTint: Color = ObexTheme.surfaceMuted
    @State private var running = false
    @State private var runningDryRun = false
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
        return map.map { (cleanDisplay($0.key), cleanDisplay(String(describing: $0.value))) }.sorted { $0.0 < $1.0 }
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

                Text("\(item.summary.scenario.replacingOccurrences(of: "-", with: " "))  ·  \(pinnedLocal ? "LOCKED ON PHONE" : "NOT LOCKED YET")")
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
                        .font(.system(size: 12, weight: .medium))
                        .foregroundStyle(runResultColor)
                        .frame(maxWidth: .infinity, alignment: .leading)
                        .padding(.horizontal, 12)
                        .padding(.vertical, 9)
                        .background(runResultTint)
                        .clipShape(RoundedRectangle(cornerRadius: 8))
                        .padding(.bottom, 10)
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
                            title: (running && !runningDryRun) ? "Running…" : "Run kill-switch now",
                            fill: ObexTheme.ember,
                            foreground: ObexTheme.ink,
                            disabled: running
                        ) {
                            Task { await execute(dryRun: false) }
                        }
                    }

                    ObexCTAButton(
                        title: (running && runningDryRun) ? "Testing…" : "Test safely (dry run)",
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
        let checklist = st["checklist"] as? [String] ?? []

        return VStack(alignment: .leading, spacing: 3) {
            Text("\(idx + 1). \(st["name"] as? String ?? sid)")
                .font(.system(size: 14, weight: .medium))
                .foregroundStyle(ObexTheme.ink)

            Text(plainStepDescription(st, action: action))
                .font(.system(size: 12))
                .foregroundStyle(ObexTheme.inkDim)

            if let tech = stepTechnicalSummary(st, action: action) {
                Text(tech)
                    .font(.system(size: 10.5, design: .monospaced))
                    .foregroundStyle(ObexTheme.inkMute)
                    .padding(.top, 1)
            }

            ForEach(Array(checklist.enumerated()), id: \.offset) { _, line in
                if !line.isEmpty {
                    Text("• \(line)")
                        .font(.system(size: 12))
                        .foregroundStyle(ObexTheme.inkMute)
                        .padding(.leading, 8)
                }
            }

            Text(formattedStatus(statusPair))
                .font(.system(size: 11, design: .monospaced))
                .foregroundStyle(colorForStatus(statusPair?.0))
                .padding(.top, 2)

            if action == "portal.checklist", let purl = st["portalUrl"] as? String, let u = URL(string: purl), purl.hasPrefix("https://") {
                Link("Open website to revoke ↗", destination: u)
                    .font(.system(size: 12, weight: .medium))
                    .foregroundStyle(ObexTheme.live)
                    .padding(.top, 2)
            }
        }
        .padding(.vertical, 9)
    }

    private func cleanDisplay(_ raw: String) -> String {
        raw.unicodeScalars.compactMap { s in
            let v = s.value
            if v == 0x061C || v == 0x180E || (0x200B...0x200F).contains(v) || (0x2028...0x202E).contains(v) || (0x2060...0x2069).contains(v) || v == 0xFEFF {
                return nil
            }
            if v < 0x20 || (0x7F...0x9F).contains(v) {
                return " "
            }
            return String(s)
        }.joined().trimmingCharacters(in: .whitespacesAndNewlines)
    }

    private func stepTechnicalSummary(_ st: [String: Any], action: String) -> String? {
        var lines: [String] = []
        switch action {
        case "http.request", "aws.sigv4":
            let method = cleanDisplay(st["method"] as? String ?? "POST")
            let url = cleanDisplay(st["url"] as? String ?? "")
            if !url.isEmpty { lines.append("\(method) \(url)") }
            let cred = cleanDisplay(st["credentialRef"] as? String ?? "")
            let awsSvc = cleanDisplay(st["awsService"] as? String ?? "")
            let awsReg = cleanDisplay(st["awsRegion"] as? String ?? "")
            if !cred.isEmpty {
                let awsInfo = awsSvc.isEmpty ? "" : "  ·  aws:\(awsSvc)\(awsReg.isEmpty ? "" : "/\(awsReg)")"
                lines.append("token: \(cred)\(awsInfo)")
            }
            if let hdrs = st["headers"] as? [String: Any], !hdrs.isEmpty {
                let joined = hdrs.keys.sorted().map { k in
                    "\(cleanDisplay(k))=\(cleanDisplay(String(describing: hdrs[k] ?? "")))"
                }.joined(separator: ", ")
                lines.append("headers: \(joined)")
            }
            let body = cleanDisplay(st["body"] as? String ?? "")
            if !body.isEmpty {
                lines.append("body: \(body)")
            }
            let dryUrl = cleanDisplay(st["dryRunUrl"] as? String ?? "")
            if !dryUrl.isEmpty {
                let dryRaw = cleanDisplay(st["dryRunMethod"] as? String ?? "")
                let dryMethod = dryRaw.isEmpty ? "GET" : dryRaw
                lines.append("dryRun: \(dryMethod) \(dryUrl)")
            }
        case "host.command":
            if let cmd = st["command"] as? [String], !cmd.isEmpty {
                let quoted = cmd.map { arg in
                    let escaped = cleanDisplay(arg).replacingOccurrences(of: "\\", with: "\\\\").replacingOccurrences(of: "\"", with: "\\\"")
                    return "\"\(escaped)\""
                }
                lines.append("cmd: " + quoted.joined(separator: " "))
            }
        case "portal.checklist":
            let purl = cleanDisplay(st["portalUrl"] as? String ?? "")
            if !purl.isEmpty { lines.append(purl) }
        default:
            break
        }
        return lines.isEmpty ? nil : lines.joined(separator: "\n")
    }

    private func plainStepDescription(_ st: [String: Any], action: String) -> String {
        let rawProv = st["provider"] as? String ?? ""
        let prov = rawProv.prefix(1).uppercased() + rawProv.dropFirst()
        switch action {
        case "generate.secret":
            let gen = st["generate"] as? [String: Any]
            let kind = gen?["kind"] as? String ?? ""
            let bytes = gen?["bytes"] as? Int ?? 32
            if kind == "version-tag" {
                return "Creates a fresh version tag on this phone to track the replacement key."
            }
            return "Creates a brand-new random \(bytes * 8)-bit key directly on this phone."
        case "portal.checklist":
            return "Opens \(prov) in your browser so you can revoke access manually."
        default:
            let method = st["method"] as? String ?? "POST"
            let rawUrl = st["url"] as? String ?? ""
            if let host = URL(string: rawUrl)?.host, !host.isEmpty {
                return "Sends HTTPS \(method) to \(host) directly from this phone."
            }
            return "Sends an authenticated HTTPS request to \(prov) from this phone."
        }
    }

    private func formattedStatus(_ statusPair: (String, String)?) -> String {
        guard let (code, msg) = statusPair else { return "Not run yet" }
        switch code {
        case "QUEUED": return "Queued…"
        case "RUNNING": return "● Running…"
        case "SKIPPED": return "Skipped"
        case "OK": return "✓ Done · \(msg)"
        case "FAILED": return "! Failed · \(msg)"
        case "PORTAL": return "→ Manual step · \(msg)"
        default: return msg.isEmpty ? code : "\(code) · \(msg)"
        }
    }

    private func colorForStatus(_ status: String?) -> Color {
        switch status {
        case "OK": return ObexTheme.live
        case "FAILED": return ObexTheme.ember
        case "PORTAL", "RUNNING": return ObexTheme.warn
        default: return ObexTheme.inkMute
        }
    }

    private func approveAndPin() async {
        do {
            _ = try await VaultStore.shared.authenticate(reason: "Lock \(item.summary.name) (\(item.summary.canonicalSha256.prefix(12)))")
            VaultStore.shared.approvePlaybookLocally(playbookId: item.summary.id, canonicalSha256: item.summary.canonicalSha256)
            pinnedLocal = true
            runResultColor = ObexTheme.live
            runResultTint = ObexTheme.surfaceMuted
            runResult = "✓ Locked on phone — syncing approval to computer…"
            let (nodeOK, nodeMsg) = await onApproveOnNode(item.summary.id, item.summary.canonicalSha256)
            runResultColor = nodeOK ? ObexTheme.live : ObexTheme.warn
            runResultTint = nodeOK ? ObexTheme.surfaceMuted : ObexTheme.warnTint
            runResult = nodeOK ? "✓ Locked on phone & computer — ready to run anytime" : "✓ Locked on phone · \(nodeMsg)"
            onRefresh()
        } catch {
            runResultColor = ObexTheme.ember
            runResultTint = ObexTheme.emberTint
            runResult = "! \(error.localizedDescription)"
        }
    }

    private func execute(dryRun: Bool) async {
        running = true
        runningDryRun = dryRun
        defer { running = false }
        let total = stepsArray.count
        let stepWord = total == 1 ? "step" : "steps"
        let refs = item.summary.requiredCredRefs
        let reason = dryRun ? "Unlock tokens to test \(item.summary.name)" : "Run kill-switch: \(item.summary.name)"
        do {
            let authCtx = (!dryRun || !refs.isEmpty) ? try await VaultStore.shared.authenticate(reason: reason) : nil
            runResultColor = ObexTheme.warn
            runResultTint = ObexTheme.warnTint
            runResult = dryRun ? "● Testing \(total) \(stepWord)…" : "● Running \(total) \(stepWord)…"
            let ids = stepsArray.enumerated().map { $0.element["id"] as? String ?? "step-\($0.offset)" }
            for (idx, sid) in ids.enumerated() {
                stepStatus[sid] = (idx == 0 ? "RUNNING" : "QUEUED", "")
            }

            let pin = dryRun ? "" : VaultStore.shared.localApprovedSha(playbookId: item.summary.id)
            let wrapper = item.wrapperJSON
            let (ok, lastErr, updates) = try await Task.detached(priority: .userInitiated) {
                let creds: [String: (VaultCredMeta, VaultSecret)] = try {
                    if let ctx = authCtx, !refs.isEmpty {
                        return try VaultStore.shared.decryptAll(refs: refs, authContext: ctx, reason: reason)
                    }
                    return [:]
                }()
                var recorded: [(String, String, String)] = []
                let (execOk, execErr) = ObexCoreBridge.executePlaybook(wrapperJSON: wrapper, pinnedSha: pin, dryRun: dryRun, creds: creds) { upd in
                    if upd.status != "RUNNING" {
                        recorded.append((upd.stepId, upd.status, upd.message))
                    }
                }
                return (execOk, execErr, recorded)
            }.value

            var seen = Set<String>()
            for (idx, upd) in updates.enumerated() {
                try? await Task.sleep(nanoseconds: 260_000_000)
                seen.insert(upd.0)
                stepStatus[upd.0] = (upd.1, upd.2)
                if idx + 1 < updates.count {
                    stepStatus[updates[idx + 1].0] = ("RUNNING", "")
                }
            }
            try? await Task.sleep(nanoseconds: 120_000_000)
            for sid in ids where !seen.contains(sid) {
                stepStatus[sid] = ("SKIPPED", "")
            }

            runResultColor = ok ? ObexTheme.live : ObexTheme.ember
            runResultTint = ok ? ObexTheme.surfaceMuted : ObexTheme.emberTint
            if dryRun {
                runResult = ok
                    ? "✓ Test passed — \(total) of \(total) \(stepWord) verified"
                    : (lastErr.isEmpty ? "! Test found issues" : "! Test failed: \(lastErr)")
            } else {
                runResult = ok
                    ? "✓ Kill-switch completed — \(total) \(stepWord) finished"
                    : (lastErr.isEmpty ? "! Kill-switch stopped on error" : "! \(lastErr)")
            }
        } catch {
            runResultColor = ObexTheme.ember
            runResultTint = ObexTheme.emberTint
            runResult = "! \(error.localizedDescription)"
        }
    }
}
