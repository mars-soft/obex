package dev.obex.mobile

import android.app.Activity
import android.app.Dialog
import android.graphics.Color
import android.graphics.Typeface
import android.graphics.drawable.ColorDrawable
import android.graphics.drawable.GradientDrawable
import android.os.Build
import android.util.TypedValue
import android.view.Gravity
import android.view.View
import android.view.Window
import android.view.WindowInsets
import android.view.WindowManager
import android.widget.LinearLayout
import android.widget.TextView

object ObexSheet {
    fun showMenu(
        activity: Activity,
        activeProfile: String,
        connectionLabel: String,
        armedPlaybooks: Int,
        totalPlaybooks: Int,
        vaultCount: Int,
        onBreakGlass: () -> Unit,
        onVault: () -> Unit,
        onCopyAgentBrief: () -> Unit,
        onProtectionLevel: () -> Unit,
        onDiscover: () -> Unit,
        onStatus: () -> Unit,
        onChangeNode: () -> Unit,
        onUnpair: () -> Unit
    ) {
        var armedUnpair = false
        lateinit var unpairTitle: TextView
        createSheet(activity) { box ->
            val d = { v: Int -> ObexTheme.dp(activity, v) }
            val modeName = ObexTheme.profileDisplayName(activeProfile)
            val modeColor = if (activeProfile == "symmetric-lockdown") ObexTheme.ember else ObexTheme.inkDim
            box.addView(menuActionRow(activity, "Protection level", modeName, ObexTheme.ink, modeColor, true) {
                it.dismiss(); onProtectionLevel()
            })
            box.addView(ObexTheme.divider(activity))
            val ksVal = when {
                armedPlaybooks > 0 -> "$armedPlaybooks ready"
                totalPlaybooks > 0 -> "$totalPlaybooks saved"
                else -> "Not set up"
            }
            box.addView(menuActionRow(activity, "Emergency kill-switch", ksVal, ObexTheme.ink, ObexTheme.inkDim, true) {
                it.dismiss(); onBreakGlass()
            })
            box.addView(ObexTheme.divider(activity))
            box.addView(menuActionRow(activity, "Saved cloud tokens", "$vaultCount", ObexTheme.ink, ObexTheme.inkDim, true) {
                it.dismiss(); onVault()
            })
            box.addView(ObexTheme.divider(activity))
            box.addView(menuActionRow(activity, "Connection status", connectionLabel, ObexTheme.ink, ObexTheme.inkDim, true) {
                it.dismiss(); onStatus()
            })
            box.addView(ObexTheme.divider(activity))
            box.addView(menuActionRow(activity, "Switch computer", "", ObexTheme.ink, ObexTheme.inkDim, true) {
                it.dismiss(); onChangeNode()
            })
            box.addView(View(activity), LinearLayout.LayoutParams(LinearLayout.LayoutParams.MATCH_PARENT, d(10)))
            box.addView(ObexTheme.divider(activity))
            box.addView(menuActionRow(activity, "Rescan computer & code", "", ObexTheme.ink, ObexTheme.inkDim, false) {
                it.dismiss(); onDiscover()
            })
            box.addView(ObexTheme.divider(activity))
            box.addView(menuActionRow(activity, "Copy fix list for AI", "", ObexTheme.ink, ObexTheme.inkDim, false) {
                it.dismiss(); onCopyAgentBrief()
            })
            box.addView(ObexTheme.divider(activity))
            val unpairRow = menuActionRow(activity, "Disconnect computer", "", ObexTheme.ember, ObexTheme.ember, false) { dlg ->
                if (!armedUnpair) {
                    armedUnpair = true
                    unpairTitle.text = "Tap again to disconnect"
                } else {
                    dlg.dismiss()
                    onUnpair()
                }
            }
            unpairTitle = unpairRow.getChildAt(0) as TextView
            box.addView(unpairRow)
            box.setPadding(d(24), d(16), d(24), d(24))
        }.show()
    }

    fun showNodeStatus(
        activity: Activity,
        rows: List<Pair<String, String>>,
        onReconnect: () -> Unit,
        onChangeNode: () -> Unit
    ) {
        createSheet(activity) { box ->
            val d = { v: Int -> ObexTheme.dp(activity, v) }
            box.setPadding(d(24), d(18), d(24), d(24))
            box.addView(TextView(activity).apply {
                text = "Connection status"
                setTextColor(ObexTheme.ink)
                setTextSize(TypedValue.COMPLEX_UNIT_SP, 17f)
                typeface = ObexTheme.fontMedium
                setPadding(0, 0, 0, d(12))
            })
            rows.forEachIndexed { idx, (k, v) ->
                if (idx > 0) box.addView(ObexTheme.divider(activity))
                val r = LinearLayout(activity).apply {
                    orientation = LinearLayout.VERTICAL
                    setPadding(0, d(9), 0, d(9))
                }
                r.addView(TextView(activity).apply {
                    text = k
                    setTextColor(ObexTheme.inkMute)
                    setTextSize(TypedValue.COMPLEX_UNIT_SP, 12f)
                })
                r.addView(TextView(activity).apply {
                    text = v
                    setTextColor(if (k == "Error") ObexTheme.ember else ObexTheme.ink)
                    setTextSize(TypedValue.COMPLEX_UNIT_SP, 13f)
                    typeface = ObexTheme.fontMono
                    setPadding(0, d(3), 0, 0)
                })
                box.addView(r)
            }
            val btns = LinearLayout(activity).apply { orientation = LinearLayout.HORIZONTAL }
            val reconnectBtn = ObexTheme.ctaButton(activity, "Reconnect", ObexTheme.ink, ObexTheme.inkDark) {
                (box.tag as? Dialog)?.dismiss()
                onReconnect()
            }
            val repairBtn = ObexTheme.ctaButton(activity, "Switch computer", ObexTheme.surfaceMuted, ObexTheme.ink) {
                (box.tag as? Dialog)?.dismiss()
                onChangeNode()
            }
            btns.addView(reconnectBtn, LinearLayout.LayoutParams(0, d(46), 1f).apply { rightMargin = d(8) })
            btns.addView(repairBtn, LinearLayout.LayoutParams(0, d(46), 1f))
            box.addView(btns, ObexTheme.lpMatch(top = d(14)))
        }.show()
    }

    fun showKeyValues(activity: Activity, title: String, rows: List<Pair<String, String>>) {
        createSheet(activity) { box ->
            val d = { v: Int -> ObexTheme.dp(activity, v) }
            box.setPadding(d(24), d(18), d(24), d(24))
            box.addView(TextView(activity).apply {
                text = title
                setTextColor(ObexTheme.ink)
                setTextSize(TypedValue.COMPLEX_UNIT_SP, 17f)
                typeface = ObexTheme.fontMedium
                setPadding(0, 0, 0, d(14))
            })
            rows.forEachIndexed { idx, (k, v) ->
                if (idx > 0) box.addView(ObexTheme.divider(activity))
                val r = LinearLayout(activity).apply {
                    orientation = LinearLayout.VERTICAL
                    setPadding(0, d(10), 0, d(10))
                }
                r.addView(TextView(activity).apply {
                    text = k
                    setTextColor(ObexTheme.inkMute)
                    setTextSize(TypedValue.COMPLEX_UNIT_SP, 12f)
                })
                r.addView(TextView(activity).apply {
                    text = v
                    setTextColor(ObexTheme.ink)
                    setTextSize(TypedValue.COMPLEX_UNIT_SP, 13f)
                    typeface = ObexTheme.fontMono
                    setPadding(0, d(3), 0, 0)
                })
                box.addView(r)
            }
        }.show()
    }

    fun confirmAction(
        activity: Activity,
        title: String,
        subtitle: String,
        actionLabel: String,
        destructive: Boolean,
        onConfirm: () -> Unit
    ) {
        createSheet(activity) { box ->
            val d = { v: Int -> ObexTheme.dp(activity, v) }
            box.setPadding(d(24), d(20), d(24), d(24))
            box.addView(TextView(activity).apply {
                text = title
                setTextColor(ObexTheme.ink)
                setTextSize(TypedValue.COMPLEX_UNIT_SP, 18f)
                typeface = ObexTheme.fontMedium
            })
            box.addView(TextView(activity).apply {
                text = subtitle
                setTextColor(ObexTheme.inkDim)
                setTextSize(TypedValue.COMPLEX_UNIT_SP, 14f)
                setPadding(0, d(6), 0, d(20))
            })
            val fill = if (destructive) ObexTheme.ember else ObexTheme.ink
            val fg = if (destructive) ObexTheme.ink else ObexTheme.inkDark
            box.addView(ObexTheme.ctaButton(activity, actionLabel, fill, fg) {
                (box.tag as? Dialog)?.dismiss()
                onConfirm()
            }, ObexTheme.lpMatch(bottom = d(10)))
            box.addView(TextView(activity).apply {
                text = "Cancel"
                setTextColor(ObexTheme.inkDim)
                setTextSize(TypedValue.COMPLEX_UNIT_SP, 15f)
                gravity = Gravity.CENTER
                minimumHeight = d(48)
                setOnClickListener { (box.tag as? Dialog)?.dismiss() }
            }, ObexTheme.lpMatch())
        }.show()
    }

    internal fun createSheet(activity: Activity, populate: (LinearLayout) -> Unit): Dialog {
        val dlg = Dialog(activity, android.R.style.Theme_DeviceDefault_NoActionBar)
        dlg.requestWindowFeature(Window.FEATURE_NO_TITLE)
        val d = { v: Int -> ObexTheme.dp(activity, v) }
        val rad = d(18).toFloat()

        val scrim = LinearLayout(activity).apply {
            orientation = LinearLayout.VERTICAL
            gravity = Gravity.BOTTOM
            setBackgroundColor(0x99000000.toInt())
            setOnClickListener { dlg.dismiss() }
        }
        val root = LinearLayout(activity).apply {
            orientation = LinearLayout.VERTICAL
            tag = dlg
            isClickable = true
            background = GradientDrawable().apply {
                setColor(ObexTheme.sheetBg)
                setStroke(d(1), ObexTheme.hairline)
                cornerRadii = floatArrayOf(rad, rad, rad, rad, 0f, 0f, 0f, 0f)
            }
        }
        val handle = View(activity).apply {
            background = ObexTheme.roundedBg(activity, ObexTheme.inkFaint, 2)
        }
        root.addView(handle, LinearLayout.LayoutParams(d(36), d(4)).apply {
            gravity = Gravity.CENTER_HORIZONTAL
            topMargin = d(10)
            bottomMargin = d(6)
        })
        populate(root)

        val baseBottom = root.paddingBottom
        root.setOnApplyWindowInsetsListener { v, insets ->
            val navBottom = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.R) {
                insets.getInsets(WindowInsets.Type.navigationBars()).bottom
            } else {
                d(16)
            }
            v.setPadding(v.paddingLeft, v.paddingTop, v.paddingRight, baseBottom + navBottom)
            insets
        }

        scrim.addView(root, ObexTheme.lpMatch())
        dlg.setContentView(scrim)
        dlg.window?.apply {
            setBackgroundDrawable(ColorDrawable(Color.TRANSPARENT))
            setLayout(WindowManager.LayoutParams.MATCH_PARENT, WindowManager.LayoutParams.MATCH_PARENT)
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.R) {
                setDecorFitsSystemWindows(false)
            }
            statusBarColor = Color.TRANSPARENT
            navigationBarColor = ObexTheme.sheetBg
        }
        return dlg
    }

    private fun menuActionRow(
        activity: Activity,
        label: String,
        value: String,
        titleColor: Int,
        valueColor: Int,
        showChevron: Boolean,
        onClick: (Dialog) -> Unit
    ): LinearLayout {
        val d = { v: Int -> ObexTheme.dp(activity, v) }
        val row = LinearLayout(activity).apply {
            orientation = LinearLayout.HORIZONTAL
            gravity = Gravity.CENTER_VERTICAL
            minimumHeight = d(54)
            isClickable = true
            isFocusable = true
            setPadding(0, d(12), 0, d(12))
            setOnClickListener {
                val dlg = (parent as? View)?.tag as? Dialog
                if (dlg != null) onClick(dlg)
            }
        }
        row.addView(TextView(activity).apply {
            text = label
            setTextColor(titleColor)
            setTextSize(TypedValue.COMPLEX_UNIT_SP, 15f)
            typeface = ObexTheme.fontMedium
        }, LinearLayout.LayoutParams(0, LinearLayout.LayoutParams.WRAP_CONTENT, 1f))
        if (value.isNotEmpty()) {
            row.addView(TextView(activity).apply {
                text = value
                setTextColor(valueColor)
                setTextSize(TypedValue.COMPLEX_UNIT_SP, 13f)
                setPadding(d(8), 0, if (showChevron) d(8) else 0, 0)
            })
        }
        if (showChevron) {
            row.addView(TextView(activity).apply {
                text = "›"
                setTextColor(ObexTheme.inkDim)
                setTextSize(TypedValue.COMPLEX_UNIT_SP, 19f)
            })
        }
        return row
    }
}
