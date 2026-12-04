package dev.obex.mobile

import android.app.Activity
import android.graphics.Typeface
import android.util.TypedValue
import android.view.Gravity
import android.view.HapticFeedbackConstants
import android.view.View
import android.widget.LinearLayout
import android.widget.ScrollView
import android.widget.TextView

object AssetSheet {
    fun show(
        activity: Activity,
        item: InventoryItem,
        onRotate: (ids: List<String>, dryRun: Boolean, forceAll: Boolean) -> Unit,
        onCopyPath: (String) -> Unit
    ) {
        ObexSheet.createSheet(activity) { box ->
            val d = { v: Int -> ObexTheme.dp(activity, v) }
            box.setPadding(d(24), d(16), d(24), d(24))

            val scroll = ScrollView(activity).apply { isVerticalScrollBarEnabled = false }
            val content = LinearLayout(activity).apply { orientation = LinearLayout.VERTICAL }

            content.addView(TextView(activity).apply {
                text = item.label
                setTextColor(ObexTheme.ink)
                setTextSize(TypedValue.COMPLEX_UNIT_SP, 18f)
                typeface = ObexTheme.fontMedium
            }, ObexTheme.lpMatch())

            val kindLabel = when (item.kind) {
                AssetKind.KEY -> "Key"
                AssetKind.CODE -> "Code finding"
                AssetKind.SETTING -> "Setting"
            }
            val chipRow = LinearLayout(activity).apply {
                orientation = LinearLayout.HORIZONTAL
                gravity = Gravity.CENTER_VERTICAL
                setPadding(0, d(6), 0, d(12))
            }
            chipRow.addView(TextView(activity).apply {
                text = "$kindLabel · ${item.issuer}"
                setTextColor(ObexTheme.inkDim)
                setTextSize(TypedValue.COMPLEX_UNIT_SP, 12f)
                typeface = ObexTheme.fontMono
                setPadding(d(8), d(3), d(8), d(3))
                background = ObexTheme.roundedBg(activity, ObexTheme.surfaceMuted, 8)
            })
            val cur = ObexTheme.formatAlg(item.currentAlg)
            val algText = if (item.targetAlg != null) "$cur → ${ObexTheme.formatAlg(item.targetAlg)}" else cur
            chipRow.addView(TextView(activity).apply {
                text = algText
                setTextColor(if (item.needsAction) ObexTheme.warn else ObexTheme.live)
                setTextSize(TypedValue.COMPLEX_UNIT_SP, 12f)
                typeface = ObexTheme.fontMono
                setPadding(d(10), 0, 0, 0)
            })
            content.addView(chipRow, ObexTheme.lpMatch())

            if (item.purpose.isNotBlank()) {
                addField(activity, content, "Details", item.purpose, mono = false)
            }

            val whereBase = item.whereLabel()
            val whereVal = when {
                item.usedBy.isBlank() -> whereBase
                item.usedBy.equals(whereBase, ignoreCase = true) -> whereBase
                item.usedBy.lowercase().contains(whereBase.lowercase()) -> item.usedBy
                else -> "$whereBase  ·  ${item.usedBy}"
            }
            addField(activity, content, "Where", whereVal, mono = false)

            if (item.kind == AssetKind.CODE && item.files.isNotEmpty()) {
                addCopyableFiles(activity, content, item, onCopyPath)
            } else if (item.location.isNotBlank()) {
                val copyVal = item.absPath.ifBlank { item.location }
                addCopyableLocation(activity, content, "Location (tap to copy)", item.location, copyVal, onCopyPath)
            }

            val capability = when (item.rotation) {
                RotationMode.AUTO -> "Automatic rotation via ${item.connector.ifBlank { "Obex" }}"
                RotationMode.GUIDED -> "Guided rotation — update via ${item.issuer}"
                RotationMode.VENDOR -> "Vendor-locked protocol — controlled by ${item.issuer}"
                RotationMode.MANUAL -> if (item.kind == AssetKind.CODE) "Manual code change" else "Manual rotation"
            }
            addField(activity, content, "Rotation", capability, mono = false)

            if (item.impact.isNotBlank()) {
                addField(activity, content, "What happens", item.impact, mono = false)
            }

            if (item.sourceNotes.isNotBlank()) {
                content.addView(ObexTheme.divider(activity))
                val notesBody = TextView(activity).apply {
                    text = item.sourceNotes
                    setTextColor(ObexTheme.inkMute)
                    setTextSize(TypedValue.COMPLEX_UNIT_SP, 12f)
                    setPadding(0, d(6), 0, d(10))
                    visibility = View.GONE
                }
                val toggle = TextView(activity).apply {
                    text = "Source notes  ›"
                    setTextColor(ObexTheme.inkDim)
                    setTextSize(TypedValue.COMPLEX_UNIT_SP, 12f)
                    typeface = ObexTheme.fontMedium
                    setPadding(0, d(10), 0, d(10))
                    setOnClickListener {
                        val open = notesBody.visibility == View.VISIBLE
                        notesBody.visibility = if (open) View.GONE else View.VISIBLE
                        text = if (open) "Source notes  ›" else "Source notes  ⌄"
                    }
                }
                content.addView(toggle)
                content.addView(notesBody)
            }

            scroll.addView(content)
            box.addView(scroll, LinearLayout.LayoutParams(
                LinearLayout.LayoutParams.MATCH_PARENT, 0, 1f
            ).apply { bottomMargin = d(12) })

            if (item.canAutoRotate) {
                val forceAll = !item.needsAction
                val primaryLabel = if (item.needsAction) "Rotate key" else "Rotate anyway"
                val fill = if (item.needsAction) ObexTheme.ink else ObexTheme.surfaceMuted
                val fg = if (item.needsAction) ObexTheme.inkDark else ObexTheme.ink
                box.addView(ObexTheme.ctaButton(activity, primaryLabel, fill, fg) {
                    (box.tag as? android.app.Dialog)?.dismiss()
                    onRotate(listOf(item.id), false, forceAll)
                }, ObexTheme.lpMatch(top = d(4)))

                val dry = TextView(activity).apply {
                    text = "Test first (dry run)"
                    setTextColor(ObexTheme.inkDim)
                    setTextSize(TypedValue.COMPLEX_UNIT_SP, 14f)
                    typeface = ObexTheme.fontMedium
                    gravity = Gravity.CENTER
                    minimumHeight = d(44)
                    setOnClickListener {
                        (box.tag as? android.app.Dialog)?.dismiss()
                        onRotate(listOf(item.id), true, forceAll)
                    }
                }
                box.addView(dry, ObexTheme.lpMatch(top = d(6)))
            } else {
                val copyLabel = if (item.kind == AssetKind.CODE) "Copy all file paths" else "Copy steps"
                val copyBtn = ObexTheme.ctaButton(activity, copyLabel, ObexTheme.surfaceMuted, ObexTheme.ink) {
                    val payload = if (item.kind == AssetKind.CODE) {
                        item.absFiles.ifEmpty { item.files }.joinToString("\n")
                    } else {
                        buildString {
                            append(item.label).append(" (").append(item.whereLabel()).append(")\n")
                            if (item.absPath.isNotBlank()) append(item.absPath).append("\n")
                            if (item.impact.isNotBlank()) append(item.impact)
                        }
                    }
                    copyText(activity, payload, onCopyPath)
                    (box.tag as? android.app.Dialog)?.dismiss()
                }
                box.addView(copyBtn, ObexTheme.lpMatch(top = d(4)))
            }
        }.show()
    }

    private fun addCopyableFiles(
        activity: Activity,
        parent: LinearLayout,
        item: InventoryItem,
        onCopyPath: (String) -> Unit
    ) {
        val d = { v: Int -> ObexTheme.dp(activity, v) }
        parent.addView(ObexTheme.divider(activity))
        val wrap = LinearLayout(activity).apply {
            orientation = LinearLayout.VERTICAL
            setPadding(0, d(9), 0, d(9))
        }
        val statusLabel = TextView(activity).apply {
            text = "Files (${item.files.size}) · tap any path to copy"
            setTextColor(ObexTheme.inkMute)
            setTextSize(TypedValue.COMPLEX_UNIT_SP, 11f)
            setPadding(0, 0, 0, d(4))
        }
        wrap.addView(statusLabel)

        val shown = item.files.take(10)
        shown.forEachIndexed { idx, displayPath ->
            val fullPath = item.absFiles.getOrNull(idx).takeUnless { it.isNullOrBlank() } ?: displayPath
            val line = TextView(activity).apply {
                text = displayPath
                setTextColor(ObexTheme.ink)
                setTextSize(TypedValue.COMPLEX_UNIT_SP, 12f)
                typeface = ObexTheme.fontMono
                setPadding(0, d(5), 0, d(5))
                setOnClickListener {
                    performHapticFeedback(HapticFeedbackConstants.CLOCK_TICK)
                    copyText(activity, fullPath, onCopyPath)
                    statusLabel.text = "Copied $displayPath"
                    statusLabel.setTextColor(ObexTheme.live)
                }
            }
            wrap.addView(line, ObexTheme.lpMatch())
        }
        if (item.files.size > shown.size) {
            wrap.addView(TextView(activity).apply {
                text = "+${item.files.size - shown.size} more"
                setTextColor(ObexTheme.inkMute)
                setTextSize(TypedValue.COMPLEX_UNIT_SP, 11f)
                typeface = ObexTheme.fontMono
                setPadding(0, d(3), 0, 0)
            })
        }
        parent.addView(wrap, ObexTheme.lpMatch())
    }

    private fun addCopyableLocation(
        activity: Activity,
        parent: LinearLayout,
        label: String,
        display: String,
        copyValue: String,
        onCopyPath: (String) -> Unit
    ) {
        val d = { v: Int -> ObexTheme.dp(activity, v) }
        parent.addView(ObexTheme.divider(activity))
        val wrap = LinearLayout(activity).apply {
            orientation = LinearLayout.VERTICAL
            setPadding(0, d(9), 0, d(9))
        }
        val hdr = TextView(activity).apply {
            text = label
            setTextColor(ObexTheme.inkMute)
            setTextSize(TypedValue.COMPLEX_UNIT_SP, 11f)
        }
        val valView = TextView(activity).apply {
            text = display
            setTextColor(ObexTheme.ink)
            setTextSize(TypedValue.COMPLEX_UNIT_SP, 12f)
            typeface = ObexTheme.fontMono
            setPadding(0, d(3), 0, 0)
        }
        wrap.setOnClickListener {
            wrap.performHapticFeedback(HapticFeedbackConstants.CLOCK_TICK)
            copyText(activity, copyValue, onCopyPath)
            hdr.text = "Copied full path"
            hdr.setTextColor(ObexTheme.live)
        }
        wrap.addView(hdr)
        wrap.addView(valView)
        parent.addView(wrap, ObexTheme.lpMatch())
    }

    private fun copyText(_activity: Activity, text: String, onCopyPath: (String) -> Unit) {
        onCopyPath(text)
    }

    private fun addField(activity: Activity, parent: LinearLayout, label: String, value: String, mono: Boolean) {
        val d = { v: Int -> ObexTheme.dp(activity, v) }
        parent.addView(ObexTheme.divider(activity))
        val wrap = LinearLayout(activity).apply {
            orientation = LinearLayout.VERTICAL
            setPadding(0, d(9), 0, d(9))
        }
        wrap.addView(TextView(activity).apply {
            text = label
            setTextColor(ObexTheme.inkMute)
            setTextSize(TypedValue.COMPLEX_UNIT_SP, 11f)
        })
        wrap.addView(TextView(activity).apply {
            text = value
            setTextColor(ObexTheme.ink)
            setTextSize(TypedValue.COMPLEX_UNIT_SP, if (mono) 12f else 14f)
            typeface = if (mono) ObexTheme.fontMono else Typeface.DEFAULT
            setPadding(0, d(3), 0, 0)
        })
        parent.addView(wrap, ObexTheme.lpMatch())
    }
}
