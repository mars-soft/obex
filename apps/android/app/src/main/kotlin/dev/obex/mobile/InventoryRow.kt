package dev.obex.mobile

import android.app.Activity
import android.graphics.drawable.GradientDrawable
import android.text.TextUtils
import android.util.TypedValue
import android.view.Gravity
import android.view.HapticFeedbackConstants
import android.widget.LinearLayout
import android.widget.TextView

object InventoryRow {
    fun buildCheckBox(activity: Activity, checked: Boolean, partial: Boolean, disabled: Boolean = false): TextView {
        val d = { v: Int -> ObexTheme.dp(activity, v) }
        return TextView(activity).apply {
            text = when {
                disabled -> ""
                checked -> "✓"
                partial -> "–"
                else -> ""
            }
            setTextColor(if (checked) ObexTheme.inkDark else ObexTheme.ink)
            setTextSize(TypedValue.COMPLEX_UNIT_SP, 12f)
            typeface = ObexTheme.fontMedium
            gravity = Gravity.CENTER
            alpha = if (disabled) 0.25f else 1f
            background = GradientDrawable().apply {
                shape = GradientDrawable.RECTANGLE
                cornerRadius = d(5).toFloat()
                if (checked && !disabled) {
                    setColor(ObexTheme.ink)
                } else {
                    setColor(if (partial && !disabled) ObexTheme.surfaceMuted else 0x00000000)
                    setStroke(d(1), if (partial && !disabled) ObexTheme.ink else ObexTheme.inkDim)
                }
            }
        }
    }

    fun buildGroupHeader(
        activity: Activity,
        title: String,
        totalCount: Int,
        selectedCount: Int,
        rotatableCount: Int,
        isExpanded: Boolean,
        selectMode: Boolean,
        onToggleSelect: () -> Unit,
        onToggleExpand: () -> Unit
    ): LinearLayout {
        val d = { v: Int -> ObexTheme.dp(activity, v) }
        val hdr = LinearLayout(activity).apply {
            orientation = LinearLayout.HORIZONTAL
            gravity = Gravity.CENTER_VERTICAL
            minimumHeight = d(44)
            setPadding(0, d(6), 0, d(6))
        }

        if (selectMode) {
            val all = rotatableCount > 0 && selectedCount == rotatableCount
            val some = selectedCount in 1 until rotatableCount
            val box = buildCheckBox(activity, all, some, disabled = rotatableCount == 0)
            val wrap = LinearLayout(activity).apply {
                gravity = Gravity.CENTER_VERTICAL
                setPadding(0, d(6), d(12), d(6))
                if (rotatableCount > 0) {
                    setOnClickListener {
                        performHapticFeedback(HapticFeedbackConstants.CLOCK_TICK)
                        onToggleSelect()
                    }
                }
            }
            wrap.addView(box, LinearLayout.LayoutParams(d(20), d(20)))
            hdr.addView(wrap)
        }

        val tapArea = LinearLayout(activity).apply {
            orientation = LinearLayout.HORIZONTAL
            gravity = Gravity.CENTER_VERTICAL
            isClickable = true
            isFocusable = true
            setPadding(0, d(4), 0, d(4))
            setOnClickListener {
                performHapticFeedback(HapticFeedbackConstants.CLOCK_TICK)
                onToggleExpand()
            }
        }
        tapArea.addView(TextView(activity).apply {
            text = title
            setTextColor(if (isExpanded) ObexTheme.ink else ObexTheme.inkDim)
            setTextSize(TypedValue.COMPLEX_UNIT_SP, 14f)
            typeface = ObexTheme.fontMedium
            maxLines = 2
            ellipsize = TextUtils.TruncateAt.END
        }, LinearLayout.LayoutParams(0, LinearLayout.LayoutParams.WRAP_CONTENT, 1f))

        val countLabel = if (selectedCount > 0) "$selectedCount/$totalCount" else "$totalCount"
        tapArea.addView(TextView(activity).apply {
            text = "$countLabel  ${if (isExpanded) "⌄" else "›"}"
            setTextColor(if (selectedCount > 0) ObexTheme.ink else ObexTheme.inkMute)
            setTextSize(TypedValue.COMPLEX_UNIT_SP, 13f)
            typeface = ObexTheme.fontMono
            setPadding(d(8), 0, 0, 0)
        })
        hdr.addView(tapArea, LinearLayout.LayoutParams(0, LinearLayout.LayoutParams.WRAP_CONTENT, 1f))
        return hdr
    }

    fun buildItemRow(
        activity: Activity,
        item: InventoryItem,
        selectMode: Boolean,
        isSelected: Boolean,
        onToggleSelect: () -> Unit,
        onOpenDetail: () -> Unit,
        onEnterSelectMode: () -> Unit
    ): LinearLayout {
        val d = { v: Int -> ObexTheme.dp(activity, v) }
        val row = LinearLayout(activity).apply {
            orientation = LinearLayout.HORIZONTAL
            gravity = Gravity.CENTER_VERTICAL
            minimumHeight = d(50)
            setPadding(d(4), d(7), 0, d(7))
            isClickable = true
            isFocusable = true
            setOnClickListener {
                if (selectMode && item.canAutoRotate) {
                    performHapticFeedback(HapticFeedbackConstants.CLOCK_TICK)
                    onToggleSelect()
                } else {
                    onOpenDetail()
                }
            }
            setOnLongClickListener {
                if (!selectMode && item.canAutoRotate) {
                    performHapticFeedback(HapticFeedbackConstants.LONG_PRESS)
                    onEnterSelectMode()
                    true
                } else {
                    false
                }
            }
        }

        if (selectMode) {
            val box = buildCheckBox(activity, isSelected, false, disabled = !item.canAutoRotate)
            val wrap = LinearLayout(activity).apply {
                gravity = Gravity.CENTER_VERTICAL
                setPadding(0, d(4), d(12), d(4))
            }
            wrap.addView(box, LinearLayout.LayoutParams(d(20), d(20)))
            row.addView(wrap)
        }

        val body = LinearLayout(activity).apply { orientation = LinearLayout.VERTICAL }
        body.addView(TextView(activity).apply {
            text = item.label
            setTextColor(ObexTheme.ink)
            setTextSize(TypedValue.COMPLEX_UNIT_SP, 14f)
            typeface = ObexTheme.fontMedium
            maxLines = 2
            ellipsize = TextUtils.TruncateAt.END
        }, ObexTheme.lpMatch())

        body.addView(TextView(activity).apply {
            text = buildSubtitle(item)
            setTextColor(ObexTheme.inkMute)
            setTextSize(TypedValue.COMPLEX_UNIT_SP, 12f)
            maxLines = 1
            ellipsize = TextUtils.TruncateAt.END
        }, ObexTheme.lpMatch(top = d(2)))

        row.addView(body, LinearLayout.LayoutParams(0, LinearLayout.LayoutParams.WRAP_CONTENT, 1f))
        row.addView(buildStatusChip(activity, item), LinearLayout.LayoutParams(
            LinearLayout.LayoutParams.WRAP_CONTENT, LinearLayout.LayoutParams.WRAP_CONTENT
        ).apply { leftMargin = d(10) })
        return row
    }

    private fun buildSubtitle(item: InventoryItem): String {
        val cur = ObexTheme.formatAlg(item.currentAlg)
        if (item.rotation == RotationMode.VENDOR) {
            return "${item.whereLabel()} · $cur · vendor protocol"
        }
        val algPart = if (item.targetAlg != null) "$cur → ${ObexTheme.formatAlg(item.targetAlg)}" else cur
        return when (item.kind) {
            AssetKind.CODE -> "${item.whereLabel()} · $algPart · edit code"
            AssetKind.SETTING -> "${item.whereLabel()} · $algPart · ${item.issuer}"
            AssetKind.KEY -> "${item.whereLabel()} · $algPart"
        }
    }

    private fun buildStatusChip(activity: Activity, item: InventoryItem): TextView {
        val d = { v: Int -> ObexTheme.dp(activity, v) }
        val (text, fg, bg) = when {
            item.rotation == RotationMode.VENDOR -> Triple("Vendor", ObexTheme.inkMute, ObexTheme.surfaceMuted)
            !item.needsAction -> Triple("Safe", ObexTheme.live, ObexTheme.surfaceMuted)
            item.canAutoRotate -> Triple("One-tap", ObexTheme.cool, ObexTheme.surfaceMuted)
            item.rotation == RotationMode.GUIDED -> Triple("Guided", ObexTheme.warn, ObexTheme.surfaceMuted)
            else -> Triple("Manual", ObexTheme.inkDim, ObexTheme.surfaceMuted)
        }
        return TextView(activity).apply {
            this.text = text
            setTextColor(fg)
            setTextSize(TypedValue.COMPLEX_UNIT_SP, 11f)
            typeface = ObexTheme.fontMono
            setPadding(d(8), d(4), d(8), d(4))
            background = ObexTheme.roundedBg(activity, bg, 10)
        }
    }
}
