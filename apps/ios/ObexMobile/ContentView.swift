import LocalAuthentication
import SwiftUI
import UIKit

struct ContentView: View {
    @State private var pairURI = ""
    @State private var pairingBusy = false
    @State private var pairingError = ""
    @State private var changingNode = false
    @State private var node: PairedNode? = PairedNode.load()
    @State private var client: ObexClient?
    @State private var streamToken = UUID()

    @State private var connState: ConnectionState = .idle
    @State private var connError = ""
    @State private var selectedProfile = "pq-hybrid-2026"
    @State private var items: [InventoryItem] = []
    @State private var peersCount = 1
    @State private var auditVerified = true
    @State private var whisperText = ""
    @State private var runningJob = false
    @State private var activeJobId = ""
    @State private var lastReport: SwapReportModel?
    @State private var openReportOnComplete = false
    @State private var lastSwapTargetAlg: String? = nil
    @State private var lastSwapForceAll = false
    @State private var playbookCount = 0
    @State private var armedPlaybookCount = 0
    @State private var activeSheet: ActiveSheet?
    @State private var queuedSheet: ActiveSheet?
    @State private var toastText = ""
    @State private var toastSeq = 0

    var body: some View {
        ZStack(alignment: .bottom) {
            ObexTheme.bg.ignoresSafeArea()

            VStack(spacing: 0) {
                ObexTopBar(
                    connState: connState,
                    onTapStatus: { if node != nil { activeSheet = .nodeStatus } },
                    onTapOverflow: { activeSheet = .overflow }
                )

                if node == nil || changingNode {
                    ScrollView {
                        PairScreenView(
                            pairURI: $pairURI,
                            rePairing: changingNode && node != nil,
                            busy: pairingBusy,
                            errorMessage: pairingError,
                            onPair: { Task { await performPairing(pairURI) } },
                            onCancel: { changingNode = false },
                            onOpenBreakGlass: { activeSheet = .breakGlass }
                        )
                    }
                } else {
                    InventoryView(
                        profileId: selectedProfile,
                        items: items,
                        whisperText: whisperText,
                        runningJob: runningJob,
                        playbookCount: playbookCount,
                        armedPlaybookCount: armedPlaybookCount,
                        onSwap: { ids, dryRun, forceAll in triggerSwap(ids: ids, dryRun: dryRun, forceAll: forceAll) },
                        onCancelJob: { Task { await cancelActiveJob() } },
                        onOpenLastReport: { if let rep = lastReport { activeSheet = .swapReport(rep, animate: false) } },
                        onOpenProtectionLevel: { activeSheet = .incidentMode },
                        onOpenBreakGlass: { activeSheet = .breakGlass },
                        onCopyAgentBrief: { Task { await copyAgentBrief() } },
                        onSelectItem: { activeSheet = .asset($0) }
                    )
                }
            }

            if !toastText.isEmpty {
                Text(toastText)
                    .font(.system(size: 13, weight: .medium))
                    .foregroundStyle(ObexTheme.ink)
                    .padding(.horizontal, 16)
                    .padding(.vertical, 10)
                    .background(ObexTheme.sheetBg)
                    .overlay(RoundedRectangle(cornerRadius: 20).stroke(ObexTheme.hairline, lineWidth: 1))
                    .clipShape(RoundedRectangle(cornerRadius: 20))
                    .padding(.bottom, 32)
                    .transition(.opacity)
            }
        }
        .preferredColorScheme(.dark)
        .onAppear { refreshVaultCounts() }
        .onOpenURL { url in
            handleDeepLink(url)
        }
        .task(id: "\(node?.deviceId ?? "none")-\(streamToken.uuidString)") {
            guard let active = node else {
                connState = .idle
                return
            }
            connState = .connecting
            let c = client ?? ObexClient(host: active.host, spkiPinHex: active.spkiPinHex)
            client = c
            Task { _ = await syncPlaybooksFromNode() }
            await c.streamEvents(
                deviceId: active.deviceId,
                onEvent: { type, data in applyStreamEvent(type, data) },
                onStatus: { live, msg in
                    if live {
                        connState = .live
                        connError = ""
                    } else {
                        connState = msg.lowercased().contains("reconnect") ? .connecting : .error
                        connError = msg
                    }
                }
            )
        }
        .sheet(item: $activeSheet, onDismiss: {
            if let next = queuedSheet {
                queuedSheet = nil
                activeSheet = next
            }
        }) { sheet in
            sheetBody(sheet)
        }
    }

    @ViewBuilder
    private func sheetBody(_ sheet: ActiveSheet) -> some View {
        switch sheet {
        case .overflow:
            OverflowMenuSheet(
                activeProfile: selectedProfile,
                isPaired: node != nil,
                connectionLabel: connState.label,
                armedPlaybooks: armedPlaybookCount,
                totalPlaybooks: playbookCount,
                vaultCount: VaultStore.shared.listCredentials().count,
                onBreakGlass: { queuedSheet = .breakGlass },
                onVault: { queuedSheet = .vault },
                onCopyAgentBrief: { Task { await copyAgentBrief() } },
                onProtectionLevel: { queuedSheet = .incidentMode },
                onRescan: { Task { await rescanNode() } },
                onNodeStatus: { queuedSheet = .nodeStatus },
                onChangeNode: {
                    pairURI = ""
                    pairingError = ""
                    changingNode = true
                },
                onUnpair: { Task { await unpairNode() } }
            )
            .presentationDetents([.medium, .large])
            .presentationDragIndicator(.hidden)

        case .breakGlass:
            BreakGlassSheet(
                rotatableCount: items.filter { $0.canAutoRotate }.count,
                nodeConnected: node != nil && connState == .live,
                onRunFullCycle: { pace, dryRun, immediate in
                    triggerSwap(ids: [], dryRun: dryRun, forceAll: true, fullCycle: true, paceSeconds: pace, immediate: immediate)
                },
                onApproveOnNode: { pbId, sha256 in
                    guard let active = node, let c = client else { return (false, "node offline") }
                    do {
                        try await c.approvePlaybook(id: pbId, sha256: sha256, deviceId: active.deviceId)
                        return (true, "approved")
                    } catch {
                        return (false, "host approve failed: \(error.localizedDescription)")
                    }
                },
                onSyncFromNode: { await syncPlaybooksFromNode() },
                onVaultChanged: { refreshVaultCounts() }
            )
            .presentationDragIndicator(.hidden)

        case .vault:
            VaultSheet { refreshVaultCounts() }
                .presentationDragIndicator(.hidden)

        case .incidentMode:
            IncidentModeSheet(activeProfile: selectedProfile, items: items) { next in
                Task { await selectProfile(next) }
            }
            .presentationDetents([.large])
            .presentationDragIndicator(.hidden)

        case .nodeStatus:
            NodeStatusSheet(
                rows: statusRows(),
                onReconnect: { streamToken = UUID() },
                onChangeNode: {
                    pairURI = ""
                    pairingError = ""
                    changingNode = true
                }
            )
            .presentationDetents([.medium, .large])
            .presentationDragIndicator(.hidden)

        case .swapReport(let rep, let anim):
            SwapReportSheet(report: rep, animate: anim) { ids in
                triggerSwap(ids: ids, dryRun: false, forceAll: lastSwapForceAll, targetAlg: lastSwapTargetAlg)
            }
            .presentationDetents([.medium, .large])
            .presentationDragIndicator(.hidden)

        case .asset(let item):
            AssetSheetView(
                item: item,
                onRotate: { ids, dryRun, forceAll, targetAlg in triggerSwap(ids: ids, dryRun: dryRun, forceAll: forceAll, targetAlg: targetAlg) },
                onCopyPath: { path in Task { await sendClipboard(path) } }
            )
            .presentationDragIndicator(.hidden)

        case .confirmPair(let rawURI, let targetHost, let pinPrefix):
            PairConfirmSheet(
                currentHost: node?.host ?? "Current node",
                currentPinPrefix: String((node?.spkiPinHex ?? "").prefix(12)),
                targetHost: targetHost,
                pinPrefix: pinPrefix
            ) {
                pairURI = rawURI
                Task { await performPairing(rawURI) }
            }
            .presentationDetents([.medium])
            .presentationDragIndicator(.hidden)
        }
    }

    private func handleDeepLink(_ url: URL) {
        guard url.scheme?.lowercased() == "obex" else { return }
        let raw = url.absoluteString
        guard let invite = try? PairingInvite.parse(raw) else {
            showToast("Invalid pairing link")
            return
        }
        if node == nil {
            pairURI = raw
            Task { await performPairing(raw) }
            return
        }
        let confirm = ActiveSheet.confirmPair(
            rawURI: raw,
            targetHost: invite.host,
            pinPrefix: String(invite.spkiPinHex.prefix(12))
        )
        if activeSheet != nil {
            queuedSheet = confirm
            activeSheet = nil
        } else {
            activeSheet = confirm
        }
    }

    private func statusRows() -> [(String, String)] {
        var rows: [(String, String)] = [
            ("Status", connState.label),
            ("Computer", node?.host ?? "Not connected"),
            ("Security fingerprint", node.map { "\(String($0.spkiPinHex.prefix(16)))…" } ?? "—"),
            ("Device", node?.deviceId ?? "—"),
            ("Protection level", ObexTheme.profileDisplayName(selectedProfile)),
            ("Audit log", auditVerified ? "Verified" : "Unverified"),
            ("Connected devices", "\(peersCount)"),
        ]
        if !connError.isEmpty { rows.append(("Error", connError)) }
        return rows
    }

    private func showToast(_ msg: String) {
        toastSeq += 1
        let seq = toastSeq
        withAnimation(.easeInOut(duration: 0.15)) { toastText = msg }
        Task {
            try? await Task.sleep(nanoseconds: 2_000_000_000)
            if seq == toastSeq {
                withAnimation(.easeInOut(duration: 0.2)) { toastText = "" }
            }
        }
    }

    private func applyStreamEvent(_ type: String, _ data: [String: Any]) {
        if type == "peers" {
            peersCount = data["peers"] as? Int ?? peersCount
            return
        }
        if type == "state_sync" {
            selectedProfile = data["selectedProfile"] as? String ?? selectedProfile
            peersCount = data["peers"] as? Int ?? 1
            auditVerified = data["auditVerified"] as? Bool ?? false
            items = InventoryParser.parse(state: data)
            if let rep = data["lastReport"] as? [String: Any] {
                lastReport = SwapReportModel.parse(rep)
            }
            if let job = data["activeJob"] as? [String: Any] {
                applyJobUpdate(job)
            } else if runningJob {
                runningJob = false
                activeJobId = ""
            }
        } else if type == "job_update" {
            applyJobUpdate(data)
        } else if type == "swap_phase" {
            runningJob = true
            if let jid = data["jobId"] as? String, !jid.isEmpty { activeJobId = jid }
            let phase = (data["phase"] as? String ?? "").uppercased()
            whisperText = "[\(phase)] \(data["assetName"] as? String ?? ""): \(data["beforeAlg"] as? String ?? "") → \(data["afterAlg"] as? String ?? "")"
        } else if type == "swap_complete" {
            runningJob = false
            activeJobId = ""
            let rep = SwapReportModel.parse(data)
            lastReport = rep
            let label = rep.dryRun ? "Test" : "Rotated"
            whisperText = rep.failed == 0 ? "\(label) · \(rep.succeeded) passed · Details ›" : "\(label) · \(rep.succeeded) ok · \(rep.failed) failed · Details ›"
            if openReportOnComplete || rep.failed > 0 {
                openReportOnComplete = false
                activeSheet = .swapReport(rep, animate: true)
            }
        }
    }

    private func applyJobUpdate(_ data: [String: Any]) {
        let status = (data["status"] as? String ?? "").lowercased()
        let jid = data["id"] as? String ?? ""
        if let msg = data["currentMessage"] as? String, !msg.isEmpty {
            whisperText = msg
        }
        if status == "completed" || status == "cancelled" {
            runningJob = false
            activeJobId = ""
        } else if !jid.isEmpty {
            activeJobId = jid
            runningJob = true
        }
    }

    private func performPairing(_ raw: String) async {
        pairingBusy = true
        pairingError = ""
        defer { pairingBusy = false }
        do {
            let invite = try PairingInvite.parse(raw)
            let devId = PairedNode.stableDeviceId()
            let newClient = ObexClient(host: invite.host, spkiPinHex: invite.spkiPinHex)
            _ = try await newClient.completePairing(token: invite.token, deviceId: devId, deviceName: UIDevice.current.name)
            let paired = PairedNode(host: invite.host, spkiPinHex: invite.spkiPinHex, deviceId: devId)
            paired.save()
            client?.close()
            client = newClient
            node = paired
            changingNode = false
            streamToken = UUID()
            showToast("Paired \(invite.host)")
        } catch {
            pairingError = error.localizedDescription
        }
    }

    private func selectProfile(_ next: String) async {
        guard let active = node, let c = client else { return }
        let prev = selectedProfile
        selectedProfile = next
        do {
            _ = try await c.signedPost(action: "profile_select", path: "/api/v1/profile/select", jsonObject: ["profile": next], deviceId: active.deviceId)
            showToast("Protection: \(ObexTheme.profileDisplayName(next))")
        } catch {
            selectedProfile = prev
            showToast("Level switch failed: \(error.localizedDescription)")
        }
    }

    private func triggerSwap(ids: [String], dryRun: Bool, forceAll: Bool, targetAlg: String? = nil, fullCycle: Bool = false, paceSeconds: Int? = nil, immediate: Bool = false) {
        if dryRun {
            Task { await runSwap(ids: ids, dryRun: true, forceAll: forceAll, targetAlg: targetAlg, fullCycle: fullCycle, paceSeconds: paceSeconds, immediate: immediate) }
            return
        }
        Task {
            do {
                let algSuffix = targetAlg.flatMap { $0.isEmpty ? nil : " → \(ObexTheme.formatAlg($0))" } ?? ""
                let reason = fullCycle ? "Authorize Obex full-cycle rotation (\(items.filter(\.canAutoRotate).count) keys)" : "Authorize live Obex rotation (\(ids.count) item(s)\(algSuffix))"
                _ = try await VaultStore.shared.authenticate(reason: reason)
                await runSwap(ids: ids, dryRun: false, forceAll: forceAll, targetAlg: targetAlg, fullCycle: fullCycle, paceSeconds: paceSeconds, immediate: immediate)
            } catch { showToast(error.localizedDescription) }
        }
    }

    private func runSwap(ids: [String], dryRun: Bool, forceAll: Bool, targetAlg: String? = nil, fullCycle: Bool = false, paceSeconds: Int? = nil, immediate: Bool = false) async {
        guard let active = node, let c = client else { return }
        lastSwapTargetAlg = targetAlg
        lastSwapForceAll = forceAll || fullCycle
        openReportOnComplete = true
        do {
            var payload: [String: Any] = ["profile": selectedProfile, "dryRun": dryRun, "forceAll": forceAll || fullCycle, "async": true]
            if !ids.isEmpty { payload["assetIds"] = ids }
            if let alg = targetAlg, !alg.isEmpty { payload["targetAlg"] = alg }
            if fullCycle { payload["fullCycle"] = true }
            if let pace = paceSeconds { payload["paceSeconds"] = pace }
            if immediate { payload["immediate"] = true }
            let res = try await c.signedPost(action: "swap", path: "/api/v1/swap", jsonObject: payload, deviceId: active.deviceId)
            if let jid = (res["id"] as? String) ?? (res["jobId"] as? String), !jid.isEmpty { activeJobId = jid; runningJob = true }
            showToast(dryRun ? "Dry run started" : (fullCycle ? "Paced full cycle started" : "Rotation started"))
        } catch { showToast("Swap failed: \(error.localizedDescription)") }
    }

    private func cancelActiveJob() async {
        guard let active = node, let c = client, !activeJobId.isEmpty else { return }
        do {
            try await c.cancelJob(jobId: activeJobId, deviceId: active.deviceId)
            runningJob = false
            activeJobId = ""
            showToast("Rotation cancelled")
        } catch {
            showToast("Cancel failed: \(error.localizedDescription)")
        }
    }

    private func sendClipboard(_ text: String) async {
        if let active = node, let c = client,
           let copied = try? await c.sendClipboard(text: text, deviceId: active.deviceId), copied {
            showToast("Copied to node clipboard")
            return
        }
        UIPasteboard.general.string = text
        showToast("Copied to clipboard")
    }

    private func copyAgentBrief() async {
        guard let active = node, let c = client else { return }
        showToast("Building fix list…")
        do {
            let (text, copied) = try await c.buildAgentBrief(deviceId: active.deviceId)
            if copied {
                showToast("Fix list copied to computer")
            } else {
                UIPasteboard.general.string = text
                showToast("Fix list copied — paste into AI")
            }
        } catch {
            showToast("Failed: \(error.localizedDescription)")
        }
    }

    private func rescanNode() async {
        guard let active = node, let c = client else { return }
        showToast("Scanning keys & repos…")
        do {
            let total = try await c.rescanNode(deviceId: active.deviceId)
            showToast("Found \(total) crypto items")
        } catch {
            showToast("Scan failed: \(error.localizedDescription)")
        }
    }

    private func unpairNode() async {
        let oldNode = node
        let oldClient = client
        var revokeFailed = false
        if let oldNode, let oldClient {
            do {
                try await oldClient.revokeDevice(deviceId: oldNode.deviceId)
            } catch {
                revokeFailed = true
            }
        }
        oldClient?.close()
        client = nil
        node = nil
        items = []
        changingNode = false
        connState = .idle
        connError = ""
        runningJob = false
        activeJobId = ""
        whisperText = ""
        selectedProfile = "pq-hybrid-2026"
        PairedNode.clear()
        showToast(revokeFailed ? "Unpaired locally — node revoke failed" : "Node unpaired")
    }

    private func syncPlaybooksFromNode() async -> Bool {
        guard let active = node, let c = client else { return false }
        do {
            let list = try await c.fetchPlaybooks(deviceId: active.deviceId)
            VaultStore.shared.cacheSyncedPlaybooks(rawArrayJSON: list)
            refreshVaultCounts()
            return true
        } catch {
            return false
        }
    }

    private func refreshVaultCounts() {
        let counts = VaultStore.shared.playbookSummaryCounts()
        playbookCount = counts.total
        armedPlaybookCount = counts.armed
    }
}
