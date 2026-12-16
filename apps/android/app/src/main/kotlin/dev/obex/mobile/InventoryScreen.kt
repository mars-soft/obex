package dev.obex.mobile

import android.app.Activity
import android.graphics.drawable.GradientDrawable
import android.text.Editable
import android.text.TextWatcher
import android.util.TypedValue
import android.view.Gravity
import android.view.HapticFeedbackConstants
import android.view.View
import android.widget.Button
import android.widget.EditText
import android.widget.HorizontalScrollView
import android.widget.LinearLayout
import android.widget.TextView

class InventoryScreen(
    private val activity: Activity,
    private val onSwap: (ids: List<String>, dryRun: Boolean, forceAll: Boolean, targetAlg: String?) -> Unit,
    private val onCancelJob: () -> Unit,
    private val onOpenLastReport: () -> Unit,
    private val onCopyPath: (String) -> Unit,
    private val onOpenProtectionLevel: () -> Unit,
    private val onOpenBreakGlass: () -> Unit,
    private val onCopyAgentBrief: () -> Unit
) {
    val stickyTopSection: LinearLayout
    val root: LinearLayout
    val actionBar: LinearLayout

    private val modeSelectorBar: LinearLayout
    private val modeDot: View
    private val modeNameView: TextView
    private val modeSwitchView: TextView
    private val summaryCard: LinearLayout
    private val whisperLine: TextView
    private val segmentsRow: LinearLayout
    private val searchInput: EditText
    private val clearSearchBtn: TextView
    private val groupBtn: TextView
    private val selectBtn: TextView
    private val activeFilterRow: LinearLayout
    private val listContainer: LinearLayout
    private val actionTitle: TextView
    private val actionSub: TextView
    private val primaryActionBtn: Button
    private val secondaryActionBtn: Button

    private var allItems: List<InventoryItem> = emptyList()
    private var activeProfileId: String = "pq-hybrid-2026"
    private var activeKind: AssetKind? = null
    private var groupBy: GroupBy = GroupBy.PROJECT
    private var query: String = ""
    private var selectMode: Boolean = false
    private var runningJob: Boolean = false
    private val selectedIds = linkedSetOf<String>()
    private val expandedGroups = linkedSetOf<String>()

    init {
        val d = { v: Int -> ObexTheme.dp(activity, v) }

        stickyTopSection = LinearLayout(activity).apply {
            orientation = LinearLayout.VERTICAL
            setBackgroundColor(ObexTheme.bg)
            setPadding(d(20), 0, d(20), 0)
            visibility = View.GONE
        }

        modeSelectorBar = LinearLayout(activity).apply {
            orientation = LinearLayout.HORIZONTAL
            gravity = Gravity.CENTER_VERTICAL
            minimumHeight = d(44)
            isClickable = true
            isFocusable = true
            setPadding(d(14), d(8), d(14), d(8))
            setOnClickListener {
                performHapticFeedback(HapticFeedbackConstants.CLOCK_TICK)
                onOpenProtectionLevel()
            }
        }
        modeDot = View(activity).apply {
            background = GradientDrawable().apply {
                shape = GradientDrawable.OVAL
                setColor(ObexTheme.live)
            }
        }
        val modePrefix = TextView(activity).apply {
            text = "Protection: "
            setTextColor(ObexTheme.inkMute)
            setTextSize(TypedValue.COMPLEX_UNIT_SP, 13f)
        }
        modeNameView = TextView(activity).apply {
            text = "Normal"
            setTextColor(ObexTheme.ink)
            setTextSize(TypedValue.COMPLEX_UNIT_SP, 13f)
            typeface = ObexTheme.fontMedium
        }
        modeSwitchView = TextView(activity).apply {
            text = "Change ▾"
            setTextColor(ObexTheme.inkDim)
            setTextSize(TypedValue.COMPLEX_UNIT_SP, 12f)
            typeface = ObexTheme.fontMedium
        }
        modeSelectorBar.addView(modeDot, LinearLayout.LayoutParams(d(8), d(8)).apply { rightMargin = d(8) })
        modeSelectorBar.addView(modePrefix)
        modeSelectorBar.addView(modeNameView, LinearLayout.LayoutParams(0, LinearLayout.LayoutParams.WRAP_CONTENT, 1f))
        modeSelectorBar.addView(modeSwitchView)
        stickyTopSection.addView(modeSelectorBar, ObexTheme.lpMatch(bottom = d(8)))

        summaryCard = LinearLayout(activity).apply { orientation = LinearLayout.VERTICAL }
        stickyTopSection.addView(summaryCard, ObexTheme.lpMatch())

        whisperLine = TextView(activity).apply {
            text = ""
            setTextColor(ObexTheme.inkMute)
            setTextSize(TypedValue.COMPLEX_UNIT_SP, 12f)
            typeface = ObexTheme.fontMono
            gravity = Gravity.CENTER
            setPadding(0, 0, 0, d(8))
            visibility = View.GONE
            setOnClickListener { onOpenLastReport() }
        }
        stickyTopSection.addView(whisperLine, ObexTheme.lpMatch())

        val segScroll = HorizontalScrollView(activity).apply { isHorizontalScrollBarEnabled = false }
        segmentsRow = LinearLayout(activity).apply {
            orientation = LinearLayout.HORIZONTAL
            setPadding(0, 0, 0, d(8))
        }
        segScroll.addView(segmentsRow)
        stickyTopSection.addView(segScroll, ObexTheme.lpMatch())

        val controlRow = LinearLayout(activity).apply {
            orientation = LinearLayout.HORIZONTAL
            gravity = Gravity.CENTER_VERTICAL
        }
        val searchBox = LinearLayout(activity).apply {
            orientation = LinearLayout.HORIZONTAL
            gravity = Gravity.CENTER_VERTICAL
            background = ObexTheme.roundedBg(activity, ObexTheme.surfaceMuted, 10)
            setPadding(d(10), 0, d(4), 0)
        }
        searchInput = EditText(activity).apply {
            hint = "Search keys, machines, repos…"
            setHintTextColor(ObexTheme.inkMute)
            setTextColor(ObexTheme.ink)
            setTextSize(TypedValue.COMPLEX_UNIT_SP, 13f)
            background = null
            setPadding(0, d(8), d(6), d(8))
            isSingleLine = true
        }
        clearSearchBtn = TextView(activity).apply {
            text = "×"
            setTextColor(ObexTheme.inkDim)
            setTextSize(TypedValue.COMPLEX_UNIT_SP, 16f)
            gravity = Gravity.CENTER
            minimumWidth = d(30)
            minimumHeight = d(32)
            visibility = View.GONE
            setOnClickListener { searchInput.setText("") }
        }
        searchInput.addTextChangedListener(object : TextWatcher {
            override fun beforeTextChanged(s: CharSequence?, start: Int, count: Int, after: Int) {}
            override fun onTextChanged(s: CharSequence?, start: Int, before: Int, count: Int) {}
            override fun afterTextChanged(s: Editable?) {
                query = s?.toString()?.trim().orEmpty()
                clearSearchBtn.visibility = if (query.isNotEmpty()) View.VISIBLE else View.GONE
                redraw()
            }
        })
        searchBox.addView(searchInput, LinearLayout.LayoutParams(0, LinearLayout.LayoutParams.WRAP_CONTENT, 1f))
        searchBox.addView(clearSearchBtn)

        groupBtn = TextView(activity).apply {
            text = "By Project"
            setTextColor(ObexTheme.inkDim)
            setTextSize(TypedValue.COMPLEX_UNIT_SP, 12f)
            typeface = ObexTheme.fontMedium
            setPadding(d(10), d(8), d(10), d(8))
            background = ObexTheme.roundedBg(activity, ObexTheme.surfaceMuted, 10)
            setOnClickListener {
                performHapticFeedback(HapticFeedbackConstants.CLOCK_TICK)
                val vals = GroupBy.values()
                groupBy = vals[(vals.indexOf(groupBy) + 1) % vals.size]
                expandedGroups.clear()
                redraw()
            }
        }
        selectBtn = TextView(activity).apply {
            text = "Select"
            setTextColor(ObexTheme.inkDim)
            setTextSize(TypedValue.COMPLEX_UNIT_SP, 12f)
            typeface = ObexTheme.fontMedium
            setPadding(d(10), d(8), d(10), d(8))
            background = ObexTheme.roundedBg(activity, ObexTheme.surfaceMuted, 10)
            setOnClickListener {
                performHapticFeedback(HapticFeedbackConstants.CLOCK_TICK)
                selectMode = !selectMode
                if (!selectMode) selectedIds.clear()
                redraw()
            }
        }
        controlRow.addView(searchBox, LinearLayout.LayoutParams(0, LinearLayout.LayoutParams.WRAP_CONTENT, 1f))
        controlRow.addView(groupBtn, LinearLayout.LayoutParams(LinearLayout.LayoutParams.WRAP_CONTENT, LinearLayout.LayoutParams.WRAP_CONTENT).apply { leftMargin = d(6) })
        controlRow.addView(selectBtn, LinearLayout.LayoutParams(LinearLayout.LayoutParams.WRAP_CONTENT, LinearLayout.LayoutParams.WRAP_CONTENT).apply { leftMargin = d(6) })
        stickyTopSection.addView(controlRow, ObexTheme.lpMatch(bottom = d(8)))

        activeFilterRow = LinearLayout(activity).apply {
            orientation = LinearLayout.HORIZONTAL
            gravity = Gravity.CENTER_VERTICAL
            visibility = View.GONE
            setPadding(0, 0, 0, d(8))
        }
        stickyTopSection.addView(activeFilterRow, ObexTheme.lpMatch())
        stickyTopSection.addView(
            ObexTheme.divider(activity),
            LinearLayout.LayoutParams(LinearLayout.LayoutParams.MATCH_PARENT, d(1))
        )

        root = LinearLayout(activity).apply {
            orientation = LinearLayout.VERTICAL
            visibility = View.GONE
        }
        listContainer = LinearLayout(activity).apply { orientation = LinearLayout.VERTICAL }
        root.addView(listContainer, ObexTheme.lpMatch())

        actionBar = LinearLayout(activity).apply {
            orientation = LinearLayout.VERTICAL
            setBackgroundColor(ObexTheme.sheetBg)
            setPadding(d(20), 0, d(20), d(18))
            visibility = View.GONE
            elevation = d(12).toFloat()
        }
        actionBar.addView(ObexTheme.divider(activity), LinearLayout.LayoutParams(LinearLayout.LayoutParams.MATCH_PARENT, d(1)).apply { bottomMargin = d(10) })
        actionTitle = TextView(activity).apply {
            setTextColor(ObexTheme.ink)
            setTextSize(TypedValue.COMPLEX_UNIT_SP, 14f)
            typeface = ObexTheme.fontMedium
        }
        actionSub = TextView(activity).apply {
            setTextColor(ObexTheme.inkMute)
            setTextSize(TypedValue.COMPLEX_UNIT_SP, 12f)
        }
        actionBar.addView(actionTitle, ObexTheme.lpMatch())
        actionBar.addView(actionSub, ObexTheme.lpMatch(bottom = d(10)))

        val btns = LinearLayout(activity).apply { orientation = LinearLayout.HORIZONTAL }
        secondaryActionBtn = ObexTheme.ctaButton(activity, "Test first", ObexTheme.surfaceMuted, ObexTheme.ink) {
            if (runningJob) onCancelJob() else runSelected(dryRun = true)
        }
        primaryActionBtn = ObexTheme.ctaButton(activity, "Rotate", ObexTheme.ink, ObexTheme.inkDark) {
            if (runningJob) onCancelJob() else runSelected(dryRun = false)
        }
        btns.addView(secondaryActionBtn, LinearLayout.LayoutParams(0, d(46), 1f).apply { rightMargin = d(8) })
        btns.addView(primaryActionBtn, LinearLayout.LayoutParams(0, d(46), 1.4f))
        actionBar.addView(btns, ObexTheme.lpMatch())
    }

    fun render(profileId: String, items: List<InventoryItem>) {
        activeProfileId = profileId
        allItems = items
        val valid = items.filter { it.canAutoRotate }.map { it.id }.toSet()
        selectedIds.retainAll(valid)
        redraw()
    }

    fun setWhisper(msg: String) {
        whisperLine.text = msg
        whisperLine.visibility = if (msg.isBlank()) View.GONE else View.VISIBLE
    }

    fun setRunningJob(running: Boolean, msg: String?) {
        runningJob = running
        if (!msg.isNullOrBlank()) setWhisper(msg)
        updateActionBar()
    }

    fun clearSelection() {
        selectedIds.clear()
        selectMode = false
        redraw()
    }

    fun handleBack(): Boolean {
        if (selectMode) {
            clearSelection()
            return true
        }
        if (activeKind != null || query.isNotEmpty()) {
            activeKind = null
            if (query.isNotEmpty()) searchInput.setText("")
            redraw()
            return true
        }
        return false
    }

    private fun filteredItems(): List<InventoryItem> = allItems.filter { item ->
        (activeKind == null || item.kind == activeKind) && item.matchesQuery(query)
    }

    private fun runSelected(dryRun: Boolean) {
        val ids = selectedIds.toList()
        if (ids.isEmpty()) return
        val forceAll = allItems.any { it.id in selectedIds && !it.needsAction }
        onSwap(ids, dryRun, forceAll, null)
    }

    private fun redraw() {
        PolicySheet.updateHomeSelector(
            activity = activity,
            bar = modeSelectorBar,
            dot = modeDot,
            nameView = modeNameView,
            switchView = modeSwitchView,
            profileId = activeProfileId
        )

        val hasAuto = allItems.any { it.canAutoRotate }
        groupBtn.text = "By ${groupBy.label}"
        selectBtn.visibility = if (hasAuto) View.VISIBLE else View.GONE
        selectBtn.text = if (selectMode) "Done" else "Select"
        selectBtn.setTextColor(if (selectMode) ObexTheme.inkDark else ObexTheme.inkDim)
        selectBtn.background = ObexTheme.roundedBg(activity, if (selectMode) ObexTheme.ink else ObexTheme.surfaceMuted, 10)

        SummaryCard.render(
            activity = activity,
            hero = summaryCard,
            allItems = allItems,
            activeKind = activeKind,
            visible = !selectMode && query.isBlank(),
            onRotateAuto = { ids -> onSwap(ids, false, false, null) },
            onOpenBreakGlass = onOpenBreakGlass,
            onCopyAgentBrief = onCopyAgentBrief
        )
        InventoryFilters.renderSegments(activity, segmentsRow, allItems, activeKind) { kind ->
            activeKind = kind
            expandedGroups.clear()
            redraw()
        }
        InventoryFilters.renderActivePills(
            activity = activity,
            row = activeFilterRow,
            selectMode = selectMode,
            visibleAuto = filteredItems().filter { it.canAutoRotate },
            selectedIds = selectedIds,
            onSelectionChanged = { redraw() }
        )
        renderList()
        updateActionBar()
    }

    private fun renderList() {
        val d = { v: Int -> ObexTheme.dp(activity, v) }
        listContainer.removeAllViews()
        val visible = filteredItems()
        if (visible.isEmpty()) {
            listContainer.addView(TextView(activity).apply {
                text = if (query.isNotBlank()) "No matches for \"$query\"" else "Nothing in this view"
                setTextColor(ObexTheme.inkMute)
                setTextSize(TypedValue.COMPLEX_UNIT_SP, 14f)
                setPadding(0, d(24), 0, 0)
            })
            return
        }

        if (groupBy == GroupBy.NONE) {
            visible.sortedWith(compareByDescending<InventoryItem> { it.canAutoRotate }.thenByDescending { it.needsAction }.thenBy { it.label })
                .forEachIndexed { idx, item ->
                    if (idx > 0) listContainer.addView(ObexTheme.divider(activity))
                    listContainer.addView(buildRow(item))
                }
            return
        }

        val byGroup = linkedMapOf<String, MutableList<InventoryItem>>()
        visible.forEach { item ->
            item.groupKeysFor(groupBy).distinct().forEach { key ->
                byGroup.getOrPut(key) { mutableListOf() }.add(item)
            }
        }
        val groups = byGroup.entries.sortedWith(
            compareByDescending<Map.Entry<String, MutableList<InventoryItem>>> { entry -> entry.value.count { it.canAutoRotate } }
                .thenByDescending { entry -> entry.value.count { it.needsAction } }
                .thenByDescending { it.value.size }
                .thenBy { it.key }
        )
        val autoExpand = query.isNotBlank() || groups.size <= 2

        groups.forEachIndexed { idx, (key, items) ->
            if (idx > 0) listContainer.addView(ObexTheme.divider(activity))
            val expanded = autoExpand || key in expandedGroups
            val rotatable = items.filter { it.canAutoRotate }
            val selectedInGroup = rotatable.count { it.id in selectedIds }

            listContainer.addView(InventoryRow.buildGroupHeader(
                activity = activity,
                title = key,
                totalCount = items.size,
                selectedCount = selectedInGroup,
                rotatableCount = rotatable.size,
                isExpanded = expanded,
                selectMode = selectMode,
                onToggleSelect = {
                    val allSel = rotatable.isNotEmpty() && selectedInGroup == rotatable.size
                    if (allSel) rotatable.forEach { selectedIds.remove(it.id) }
                    else rotatable.forEach { selectedIds.add(it.id) }
                    redraw()
                },
                onToggleExpand = {
                    if (key in expandedGroups) expandedGroups.remove(key) else expandedGroups.add(key)
                    redraw()
                }
            ), ObexTheme.lpMatch())

            if (expanded) {
                items.sortedWith(compareByDescending<InventoryItem> { it.canAutoRotate }.thenByDescending { it.needsAction }.thenBy { it.label })
                    .forEachIndexed { rIdx, item ->
                        if (rIdx > 0) listContainer.addView(ObexTheme.divider(activity))
                        listContainer.addView(buildRow(item))
                    }
            }
        }
    }

    private fun buildRow(item: InventoryItem): LinearLayout = InventoryRow.buildItemRow(
        activity = activity,
        item = item,
        selectMode = selectMode,
        isSelected = item.id in selectedIds,
        onToggleSelect = {
            if (item.id in selectedIds) selectedIds.remove(item.id) else selectedIds.add(item.id)
            redraw()
        },
        onOpenDetail = { AssetSheet.show(activity, item, onSwap, onCopyPath) },
        onRotateOne = {
            if (!runningJob && item.canAutoRotate) {
                onSwap(listOf(item.id), false, !item.needsAction, null)
            }
        },
        onEnterSelectMode = {
            selectMode = true
            selectedIds.add(item.id)
            redraw()
        }
    )

    private fun updateActionBar() {
        val visible = root.visibility == View.VISIBLE
        if (runningJob) {
            actionBar.visibility = if (visible) View.VISIBLE else View.GONE
            actionTitle.text = "Rotation in progress"
            actionSub.text = "Tap cancel to stop between keys"
            secondaryActionBtn.visibility = View.GONE
            primaryActionBtn.text = "Cancel"
            ObexTheme.styleCta(activity, primaryActionBtn, ObexTheme.surfaceMuted, ObexTheme.ember, true)
            listContainer.setPadding(0, 0, 0, ObexTheme.dp(activity, 120))
            return
        }
        val n = selectedIds.size
        val show = visible && selectMode && n > 0
        actionBar.visibility = if (show) View.VISIBLE else View.GONE
        listContainer.setPadding(0, 0, 0, ObexTheme.dp(activity, if (show) 128 else 24))
        if (show) {
            val nonAutoVisible = filteredItems().count { !it.canAutoRotate }
            actionTitle.text = "$n one-tap ${if (n == 1) "key" else "keys"} selected"
            actionSub.text = if (nonAutoVisible > 0) "$nonAutoVisible manual/guided items skipped" else "Ready to rotate"
            secondaryActionBtn.visibility = View.VISIBLE
            secondaryActionBtn.text = "Test first"
            primaryActionBtn.text = "Rotate $n"
            ObexTheme.styleCta(activity, primaryActionBtn, ObexTheme.ink, ObexTheme.inkDark, true)
        }
    }
}
