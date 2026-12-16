import SwiftUI

struct InventoryView: View {
    let profileId: String
    let items: [InventoryItem]
    let whisperText: String
    let runningJob: Bool
    let playbookCount: Int
    let armedPlaybookCount: Int
    let onSwap: ([String], Bool, Bool) -> Void
    let onCancelJob: () -> Void
    let onOpenLastReport: () -> Void
    let onOpenProtectionLevel: () -> Void
    let onOpenBreakGlass: () -> Void
    let onCopyAgentBrief: () -> Void
    let onSelectItem: (InventoryItem) -> Void

    @State private var activeKind: AssetKind? = nil
    @State private var groupBy: GroupBy = .project
    @State private var query = ""
    @State private var selectMode = false
    @State private var selectedIds: Set<String> = []
    @State private var expandedGroups: Set<String> = []

    private var filtered: [InventoryItem] {
        items.filter { item in
            (activeKind == nil || item.kind == activeKind) && item.matchesQuery(query)
        }
    }

    private var hasAuto: Bool {
        items.contains(where: { $0.canAutoRotate })
    }

    private var showHero: Bool {
        !selectMode && query.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty
    }

    var body: some View {
        VStack(spacing: 0) {
            stickyHeader
            ScrollView {
                LazyVStack(spacing: 0) {
                    inventoryList
                }
                .padding(.horizontal, 20)
                .padding(.bottom, (runningJob || (selectMode && !selectedIds.isEmpty)) ? 130 : 28)
            }
            if runningJob || (selectMode && !selectedIds.isEmpty) {
                bottomActionBar
            }
        }
        .background(ObexTheme.bg)
        .onChange(of: items.filter(\.canAutoRotate).map(\.id)) { _, validIds in
            selectedIds.formIntersection(Set(validIds))
        }
    }

    private var stickyHeader: some View {
        let isEmergency = profileId == "symmetric-lockdown"
        let accent = ObexTheme.profileAccentColor(profileId)
        let dotColor = profileId == "pq-hybrid-2026" ? ObexTheme.live : accent
        let borderColor = profileId == "pq-hybrid-2026" ? ObexTheme.hairline : accent
        return VStack(spacing: 0) {
            Button(action: onOpenProtectionLevel) {
                HStack(spacing: 8) {
                    Circle()
                        .fill(dotColor)
                        .frame(width: 8, height: 8)
                    Text("Protection:")
                        .font(.system(size: 13))
                        .foregroundStyle(ObexTheme.inkMute)
                    Text(ObexTheme.profileDisplayName(profileId))
                        .font(.system(size: 13, weight: .medium))
                        .foregroundStyle(isEmergency ? ObexTheme.ember : ObexTheme.ink)
                    Spacer()
                    Text("Change ▾")
                        .font(.system(size: 12, weight: .medium))
                        .foregroundStyle(isEmergency ? ObexTheme.ember : ObexTheme.inkDim)
                }
                .padding(.horizontal, 14)
                .frame(maxWidth: .infinity, minHeight: 44)
                .background(isEmergency ? ObexTheme.emberTint : ObexTheme.surfaceMuted)
                .overlay(RoundedRectangle(cornerRadius: 12).stroke(borderColor, lineWidth: 1))
                .clipShape(RoundedRectangle(cornerRadius: 12))
            }
            .buttonStyle(.plain)
            .padding(.bottom, 8)

            if showHero {
                SummaryCardView(
                    items: items,
                    activeKind: activeKind,
                    playbookCount: playbookCount,
                    armedPlaybookCount: armedPlaybookCount,
                    onRotateAuto: { onSwap($0, false, false) },
                    onOpenBreakGlass: onOpenBreakGlass,
                    onCopyAgentBrief: onCopyAgentBrief
                )
            }

            if !whisperText.isEmpty {
                Button(action: onOpenLastReport) {
                    Text(whisperText)
                        .font(.system(size: 12, design: .monospaced))
                        .foregroundStyle(ObexTheme.inkMute)
                        .frame(maxWidth: .infinity)
                        .padding(.bottom, 8)
                }
                .buttonStyle(.plain)
            }

            segmentTabs
                .padding(.bottom, 8)

            controlBar
                .padding(.bottom, 8)

            if selectMode {
                selectBulkBar
                    .padding(.bottom, 8)
            }

            ObexDivider()
        }
        .padding(.horizontal, 20)
        .background(ObexTheme.bg)
    }

    private var segmentTabs: some View {
        ScrollView(.horizontal, showsIndicators: false) {
            HStack(spacing: 14) {
                segmentPill(title: "All (\(items.count))", selected: activeKind == nil) {
                    activeKind = nil
                    expandedGroups.removeAll()
                }
                ForEach(AssetKind.allCases, id: \.self) { kind in
                    let count = items.filter { $0.kind == kind }.count
                    segmentPill(title: "\(kind.rawValue) (\(count))", selected: activeKind == kind) {
                        activeKind = kind
                        expandedGroups.removeAll()
                    }
                }
            }
        }
    }

    private func segmentPill(title: String, selected: Bool, action: @escaping () -> Void) -> some View {
        Button(action: action) {
            VStack(spacing: 6) {
                Text(title)
                    .font(.system(size: 13, weight: selected ? .medium : .regular))
                    .foregroundStyle(selected ? ObexTheme.ink : ObexTheme.inkMute)
                Rectangle()
                    .fill(selected ? ObexTheme.ink : Color.clear)
                    .frame(height: 2)
            }
            .padding(.horizontal, 4)
        }
        .buttonStyle(.plain)
    }

    private var controlBar: some View {
        HStack(spacing: 6) {
            HStack(spacing: 6) {
                TextField(
                    "Search keys, machines, repos…",
                    text: $query,
                    prompt: Text("Search keys, machines, repos…").foregroundColor(ObexTheme.inkMute)
                )
                .font(.system(size: 13))
                .foregroundStyle(ObexTheme.ink)
                .textInputAutocapitalization(.never)
                .autocorrectionDisabled()

                if !query.isEmpty {
                    Button("×") { query = "" }
                        .font(.system(size: 16))
                        .foregroundStyle(ObexTheme.inkDim)
                        .buttonStyle(.plain)
                }
            }
            .padding(.horizontal, 10)
            .padding(.vertical, 8)
            .background(ObexTheme.surfaceMuted)
            .clipShape(RoundedRectangle(cornerRadius: 10))

            Button("By \(groupBy.rawValue)") {
                groupBy = groupBy.next()
                expandedGroups.removeAll()
            }
            .font(.system(size: 12, weight: .medium))
            .foregroundStyle(ObexTheme.inkDim)
            .padding(.horizontal, 10)
            .padding(.vertical, 8)
            .background(ObexTheme.surfaceMuted)
            .clipShape(RoundedRectangle(cornerRadius: 10))
            .buttonStyle(.plain)

            if hasAuto {
                Button(selectMode ? "Done" : "Select") {
                    selectMode.toggle()
                    if !selectMode { selectedIds.removeAll() }
                }
                .font(.system(size: 12, weight: .medium))
                .foregroundStyle(selectMode ? ObexTheme.inkDark : ObexTheme.inkDim)
                .padding(.horizontal, 10)
                .padding(.vertical, 8)
                .background(selectMode ? ObexTheme.ink : ObexTheme.surfaceMuted)
                .clipShape(RoundedRectangle(cornerRadius: 10))
                .buttonStyle(.plain)
            }
        }
    }

    private var selectBulkBar: some View {
        let visibleAuto = filtered.filter { $0.canAutoRotate }
        let allSel = !visibleAuto.isEmpty && visibleAuto.allSatisfy { selectedIds.contains($0.id) }
        return HStack(spacing: 8) {
            Button(allSel ? "Clear all" : "Select all auto (\(visibleAuto.count))") {
                if allSel {
                    selectedIds.removeAll()
                } else {
                    visibleAuto.forEach { selectedIds.insert($0.id) }
                }
            }
            .font(.system(size: 12, weight: .medium))
            .foregroundStyle(ObexTheme.ink)
            .padding(.horizontal, 10)
            .padding(.vertical, 6)
            .background(ObexTheme.surfaceMuted)
            .clipShape(RoundedRectangle(cornerRadius: 8))
            .buttonStyle(.plain)

            Spacer()
        }
    }

    @ViewBuilder
    private var inventoryList: some View {
        if filtered.isEmpty {
            Text(query.isEmpty ? "Nothing in this view" : "No matches for \"\(query)\"")
                .font(.system(size: 14))
                .foregroundStyle(ObexTheme.inkMute)
                .frame(maxWidth: .infinity, alignment: .leading)
                .padding(.top, 24)
        } else if groupBy == .none {
            let sorted = filtered.sorted { ($0.canAutoRotate ? 0 : 1, $0.needsAction ? 0 : 1, $0.label) < ($1.canAutoRotate ? 0 : 1, $1.needsAction ? 0 : 1, $1.label) }
            ForEach(Array(sorted.enumerated()), id: \.element.id) { idx, item in
                if idx > 0 { ObexDivider() }
                itemRow(item)
            }
        } else {
            let grouped = buildGroups()
            let autoExpand = !query.isEmpty || grouped.count <= 2
            ForEach(Array(grouped.enumerated()), id: \.element.0) { idx, pair in
                let (key, groupItems) = pair
                let expanded = autoExpand || expandedGroups.contains(key)
                if idx > 0 { ObexDivider() }
                groupHeader(key: key, items: groupItems, expanded: expanded)
                if expanded {
                    let sorted = groupItems.sorted { ($0.canAutoRotate ? 0 : 1, $0.needsAction ? 0 : 1, $0.label) < ($1.canAutoRotate ? 0 : 1, $1.needsAction ? 0 : 1, $1.label) }
                    ForEach(Array(sorted.enumerated()), id: \.element.id) { rIdx, item in
                        if rIdx > 0 { ObexDivider() }
                        itemRow(item)
                    }
                }
            }
        }
    }

    private func buildGroups() -> [(String, [InventoryItem])] {
        var map: [String: [InventoryItem]] = [:]
        for item in filtered {
            for k in Set(item.groupKeys(for: groupBy)) {
                map[k, default: []].append(item)
            }
        }
        return map.sorted { lhs, rhs in
            let lAuto = lhs.value.filter { $0.canAutoRotate }.count
            let rAuto = rhs.value.filter { $0.canAutoRotate }.count
            if lAuto != rAuto { return lAuto > rAuto }
            let lNeed = lhs.value.filter { $0.needsAction }.count
            let rNeed = rhs.value.filter { $0.needsAction }.count
            if lNeed != rNeed { return lNeed > rNeed }
            if lhs.value.count != rhs.value.count { return lhs.value.count > rhs.value.count }
            return lhs.key < rhs.key
        }
    }

    private func groupHeader(key: String, items: [InventoryItem], expanded: Bool) -> some View {
        let rotatable = items.filter { $0.canAutoRotate }
        let selectedInGroup = rotatable.filter { selectedIds.contains($0.id) }.count
        let allSel = !rotatable.isEmpty && selectedInGroup == rotatable.count
        let partial = selectedInGroup > 0 && selectedInGroup < rotatable.count

        return HStack(spacing: 12) {
            if selectMode {
                Button {
                    guard !rotatable.isEmpty else { return }
                    if allSel {
                        rotatable.forEach { selectedIds.remove($0.id) }
                    } else {
                        rotatable.forEach { selectedIds.insert($0.id) }
                    }
                } label: {
                    checkBox(checked: allSel, partial: partial, disabled: rotatable.isEmpty)
                }
                .buttonStyle(.plain)
            }

            Button {
                if expandedGroups.contains(key) {
                    expandedGroups.remove(key)
                } else {
                    expandedGroups.insert(key)
                }
            } label: {
                HStack {
                    Text(key)
                        .font(.system(size: 14, weight: .medium))
                        .foregroundStyle(expanded ? ObexTheme.ink : ObexTheme.inkDim)
                        .lineLimit(2)
                    Spacer()
                    let countLabel = selectedInGroup > 0 ? "\(selectedInGroup)/\(items.count)" : "\(items.count)"
                    Text("\(countLabel)  \(expanded ? "⌄" : "›")")
                        .font(.system(size: 13, design: .monospaced))
                        .foregroundStyle(selectedInGroup > 0 ? ObexTheme.ink : ObexTheme.inkMute)
                }
                .frame(minHeight: 44)
                .contentShape(Rectangle())
            }
            .buttonStyle(.plain)
        }
    }

    private func itemRow(_ item: InventoryItem) -> some View {
        let selected = selectedIds.contains(item.id)
        return HStack(spacing: 10) {
            Button {
                if selectMode && item.canAutoRotate {
                    if selected { selectedIds.remove(item.id) } else { selectedIds.insert(item.id) }
                } else {
                    onSelectItem(item)
                }
            } label: {
                HStack(spacing: 10) {
                    if selectMode {
                        checkBox(checked: selected, partial: false, disabled: !item.canAutoRotate)
                    }
                    VStack(alignment: .leading, spacing: 2) {
                        Text(item.label)
                            .font(.system(size: 14, weight: .medium))
                            .foregroundStyle(ObexTheme.ink)
                            .lineLimit(2)
                        Text(item.subtitle())
                            .font(.system(size: 12))
                            .foregroundStyle(ObexTheme.inkMute)
                            .lineLimit(1)
                    }
                    Spacer()
                }
                .contentShape(Rectangle())
            }
            .buttonStyle(.plain)

            statusIndicator(item)
        }
        .padding(.vertical, 8)
        .padding(.leading, 4)
    }

    @ViewBuilder
    private func statusIndicator(_ item: InventoryItem) -> some View {
        if item.canAutoRotate {
            Button {
                if !runningJob && !selectMode {
                    onSwap([item.id], false, !item.needsAction)
                }
            } label: {
                Image(systemName: "arrow.triangle.2.circlepath")
                    .font(.system(size: 16, weight: .semibold))
                    .foregroundStyle(ObexTheme.warn)
                    .frame(width: 38, height: 38)
                    .background(ObexTheme.warnTint)
                    .overlay(Circle().stroke(ObexTheme.warn.opacity(0.45), lineWidth: 1))
                    .clipShape(Circle())
            }
            .buttonStyle(.plain)
            .opacity(selectMode ? 0.45 : 1.0)
            .accessibilityLabel("Rotate \(item.label)")
        } else if item.isVendorOrUnsupported {
            Image(systemName: "nosign")
                .font(.system(size: 16, weight: .semibold))
                .foregroundStyle(ObexTheme.ember)
                .frame(width: 38, height: 38)
                .background(ObexTheme.emberTint)
                .clipShape(Circle())
                .accessibilityLabel("Unsupported or vendor-owned")
        } else if item.needsAction {
            Image(systemName: "chevron.left.forwardslash.chevron.right")
                .font(.system(size: 14, weight: .semibold))
                .foregroundStyle(item.kind == .code ? ObexTheme.cool : ObexTheme.inkDim)
                .frame(width: 38, height: 38)
                .background(item.kind == .code ? ObexTheme.coolTint : ObexTheme.surfaceMuted)
                .clipShape(Circle())
                .accessibilityLabel("Migration required")
        } else {
            Image(systemName: "checkmark")
                .font(.system(size: 14, weight: .semibold))
                .foregroundStyle(ObexTheme.live)
                .frame(width: 38, height: 38)
                .background(ObexTheme.surfaceMuted)
                .clipShape(Circle())
                .accessibilityLabel("Safe")
        }
    }

    private func checkBox(checked: Bool, partial: Bool, disabled: Bool) -> some View {
        let sym = disabled ? "" : (checked ? "✓" : (partial ? "–" : ""))
        return Text(sym)
            .font(.system(size: 12, weight: .medium))
            .foregroundStyle(checked ? ObexTheme.inkDark : ObexTheme.ink)
            .frame(width: 20, height: 20)
            .background(checked && !disabled ? ObexTheme.ink : (partial && !disabled ? ObexTheme.surfaceMuted : Color.clear))
            .overlay(
                RoundedRectangle(cornerRadius: 5)
                    .stroke(checked && !disabled ? ObexTheme.ink : (partial && !disabled ? ObexTheme.ink : ObexTheme.inkDim), lineWidth: 1)
            )
            .clipShape(RoundedRectangle(cornerRadius: 5))
            .opacity(disabled ? 0.25 : 1.0)
    }

    private var bottomActionBar: some View {
        let n = selectedIds.count
        let nonAutoVisible = filtered.filter { !$0.canAutoRotate }.count
        return VStack(alignment: .leading, spacing: 0) {
            ObexDivider()
                .padding(.bottom, 10)
            Text(runningJob ? "Rotation in progress" : "\(n) one-tap \(n == 1 ? "key" : "keys") selected")
                .font(.system(size: 14, weight: .medium))
                .foregroundStyle(ObexTheme.ink)
            Text(runningJob ? "Tap cancel to stop between keys" : (nonAutoVisible > 0 ? "\(nonAutoVisible) manual/guided items skipped" : "Ready to rotate"))
                .font(.system(size: 12))
                .foregroundStyle(ObexTheme.inkMute)
                .padding(.bottom, 10)

            HStack(spacing: 8) {
                if runningJob {
                    ObexCTAButton(title: "Cancel", fill: ObexTheme.surfaceMuted, foreground: ObexTheme.ember, minHeight: 46, action: onCancelJob)
                } else {
                    ObexCTAButton(title: "Test first", fill: ObexTheme.surfaceMuted, foreground: ObexTheme.ink, minHeight: 46) {
                        runSelected(dryRun: true)
                    }
                    ObexCTAButton(title: "Rotate \(n)", fill: ObexTheme.ink, foreground: ObexTheme.inkDark, minHeight: 46) {
                        runSelected(dryRun: false)
                    }
                }
            }
        }
        .padding(.horizontal, 20)
        .padding(.bottom, 18)
        .background(ObexTheme.sheetBg)
    }

    private func runSelected(dryRun: Bool) {
        let ids = Array(selectedIds)
        guard !ids.isEmpty else { return }
        let forceAll = items.contains(where: { selectedIds.contains($0.id) && !$0.needsAction })
        onSwap(ids, dryRun, forceAll)
    }
}
