package dev.obex.mobile

import android.app.Activity
import android.util.TypedValue
import android.view.HapticFeedbackConstants
import android.view.View
import android.widget.LinearLayout
import android.widget.TextView

object InventoryFilters {
    fun renderSegments(
        activity: Activity,
        row: LinearLayout,
        allItems: List<InventoryItem>,
        activeKind: AssetKind?,
        onSelectKind: (AssetKind?) -> Unit
    ) {
        val d = { v: Int -> ObexTheme.dp(activity, v) }
        row.removeAllViews()
        val tabs = listOf<Pair<AssetKind?, String>>(
            null to "All (${allItems.size})",
            AssetKind.KEY to "Keys (${allItems.count { it.kind == AssetKind.KEY }})",
            AssetKind.CODE to "Code (${allItems.count { it.kind == AssetKind.CODE }})",
            AssetKind.SETTING to "Settings (${allItems.count { it.kind == AssetKind.SETTING }})"
        )
        tabs.forEachIndexed { idx, (kind, label) ->
            val sel = activeKind == kind
            val chip = TextView(activity).apply {
                text = label
                setTextColor(if (sel) ObexTheme.inkDark else ObexTheme.inkDim)
                setTextSize(TypedValue.COMPLEX_UNIT_SP, 12f)
                typeface = ObexTheme.fontMedium
                setPadding(d(12), d(7), d(12), d(7))
                background = ObexTheme.roundedBg(activity, if (sel) ObexTheme.ink else ObexTheme.surfaceMuted, 16)
                setOnClickListener {
                    performHapticFeedback(HapticFeedbackConstants.CLOCK_TICK)
                    onSelectKind(kind)
                }
            }
            row.addView(chip, LinearLayout.LayoutParams(
                LinearLayout.LayoutParams.WRAP_CONTENT, LinearLayout.LayoutParams.WRAP_CONTENT
            ).apply { if (idx > 0) leftMargin = d(8) })
        }
    }

    fun renderActivePills(
        activity: Activity,
        row: LinearLayout,
        selectMode: Boolean,
        visibleAuto: List<InventoryItem>,
        selectedIds: MutableSet<String>,
        onSelectionChanged: () -> Unit
    ) {
        val d = { v: Int -> ObexTheme.dp(activity, v) }
        row.removeAllViews()
        if (selectMode && visibleAuto.isNotEmpty()) {
            val allSel = visibleAuto.all { it.id in selectedIds }
            val selAll = TextView(activity).apply {
                text = if (allSel) "Deselect ${visibleAuto.size} auto" else "Select all ${visibleAuto.size} auto"
                setTextColor(if (allSel) ObexTheme.inkDark else ObexTheme.ink)
                setTextSize(TypedValue.COMPLEX_UNIT_SP, 11f)
                typeface = ObexTheme.fontMedium
                setPadding(d(10), d(5), d(10), d(5))
                background = ObexTheme.roundedBg(activity, if (allSel) ObexTheme.ink else ObexTheme.surfaceMuted, 12)
                setOnClickListener {
                    if (allSel) visibleAuto.forEach { selectedIds.remove(it.id) }
                    else visibleAuto.forEach { selectedIds.add(it.id) }
                    onSelectionChanged()
                }
            }
            row.addView(selAll)
        }
        row.visibility = if (row.childCount > 0) View.VISIBLE else View.GONE
    }
}
