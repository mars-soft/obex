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
import android.widget.ScrollView
import android.widget.TextView
import org.json.JSONObject

object ObexSheet {
    fun showMenu(
        activity: Activity,
        activeProfile: String,
        onBreakGlass: () -> Unit,
        onVault: () -> Unit,
        onCopyAgentBrief: () -> Unit,
        onIncidentMode: () -> Unit,
        onDiscover: () -> Unit,
        onStatus: () -> Unit,
        onChangeNode: () -> Unit,
        onUnpair: () -> Unit
    ) {
        var armedUnpair = false
        lateinit var unpairRow: TextView
        createSheet(activity) { box ->
            val d = { v: Int -> ObexTheme.dp(activity, v) }
            box.addView(sheetRow(activity, "Break glass playbooks", ObexTheme.ember, true) {
                it.dismiss(); onBreakGlass()
            })
            box.addView(ObexTheme.divider(activity))
            box.addView(sheetRow(activity, "Phone token vault", ObexTheme.ink, true) {
                it.dismiss(); onVault()
            })
            box.addView(ObexTheme.divider(activity))
            box.addView(sheetRow(activity, "Copy agent brief", ObexTheme.ink, true) {
                it.dismiss()
                onCopyAgentBrief()
            })
            box.addView(ObexTheme.divider(activity))
            val modeLabel = if (activeProfile == "pq-hybrid-2026") {
                "Incident mode (Standard)"
            } else {
                "Incident mode · ${ObexTheme.profileDisplayName(activeProfile)}"
            }
            box.addView(sheetRow(activity, modeLabel, if (activeProfile == "pq-hybrid-2026") ObexTheme.ink else ObexTheme.ember, true) {
                it.dismiss()
                onIncidentMode()
            })
            box.addView(ObexTheme.divider(activity))
            box.addView(sheetRow(activity, "Rescan keys & fleet", ObexTheme.ink, true) {
                it.dismiss()
                onDiscover()
            })
            box.addView(ObexTheme.divider(activity))
            box.addView(sheetRow(activity, "Node status", ObexTheme.ink, true) {
                it.dismiss()
                onStatus()
            })
            box.addView(ObexTheme.divider(activity))
            box.addView(sheetRow(activity, "Change / re-pair node", ObexTheme.ink, true) {
                it.dismiss()
                onChangeNode()
            })
            box.addView(ObexTheme.divider(activity))
            unpairRow = sheetRow(activity, "Unpair node", ObexTheme.ember, true) { dlg ->
                if (!armedUnpair) {
                    armedUnpair = true
                    unpairRow.text = "Tap again to unpair"
                } else {
                    dlg.dismiss()
                    onUnpair()
                }
            }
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
                text = "Node status"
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
            val repairBtn = ObexTheme.ctaButton(activity, "Re-pair", ObexTheme.surfaceMuted, ObexTheme.ink) {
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

    fun showIncidentMode(
        activity: Activity,
        currentProfile: String,
        items: List<InventoryItem>,
        onSelect: (String) -> Unit
    ) {
        val rsaCount = items.count { InventoryParser.isRsaAlg(it.currentAlg) }
        val pubKeyCount = items.count { InventoryParser.isPublicKeyAlg(it.currentAlg) }
        val modes = listOf(
            Triple("pq-hybrid-2026", "Standard", "Default posture · upgrades RSA and legacy ciphers to PQ-hybrid TLS + modern keys"),
            Triple("rsa-evict-2026", "RSA compromised", "Emergency · flags all $rsaCount RSA keys & code findings for immediate replacement"),
            Triple("pqc-evict-2026", "RSA + ECC compromised", "Immediate RSA + ECC eviction → ML-DSA-65 + PQ TLS · flags all $pubKeyCount classical public-key assets"),
            Triple("symmetric-lockdown", "All public-key crypto compromised", "Max emergency · replaces all $pubKeyCount public-key assets with 256-bit symmetric secrets & PQ primitives")
        )
        createSheet(activity) { box ->
            val d = { v: Int -> ObexTheme.dp(activity, v) }
            box.setPadding(d(24), d(18), d(24), d(24))
            box.addView(TextView(activity).apply {
                text = "Incident mode"
                setTextColor(ObexTheme.ink)
                setTextSize(TypedValue.COMPLEX_UNIT_SP, 18f)
                typeface = ObexTheme.fontMedium
                setPadding(0, 0, 0, d(6))
            })
            box.addView(TextView(activity).apply {
                text = "Changes which algorithms are flagged for replacement across your inventory."
                setTextColor(ObexTheme.inkMute)
                setTextSize(TypedValue.COMPLEX_UNIT_SP, 13f)
                setPadding(0, 0, 0, d(12))
            })
            modes.forEachIndexed { idx, (id, title, desc) ->
                if (idx > 0) box.addView(ObexTheme.divider(activity))
                val active = id == currentProfile
                val row = LinearLayout(activity).apply {
                    orientation = LinearLayout.VERTICAL
                    setPadding(0, d(12), 0, d(12))
                    setOnClickListener {
                        (box.tag as? Dialog)?.dismiss()
                        if (!active) onSelect(id)
                    }
                }
                row.addView(TextView(activity).apply {
                    text = if (active) "$title  ·  Active" else title
                    setTextColor(if (active) ObexTheme.live else if (id == "pq-hybrid-2026") ObexTheme.ink else ObexTheme.ember)
                    setTextSize(TypedValue.COMPLEX_UNIT_SP, 15f)
                    typeface = ObexTheme.fontMedium
                })
                row.addView(TextView(activity).apply {
                    text = desc
                    setTextColor(ObexTheme.inkDim)
                    setTextSize(TypedValue.COMPLEX_UNIT_SP, 12f)
                    setPadding(0, d(3), 0, 0)
                })
                box.addView(row, ObexTheme.lpMatch())
            }
        }.show()
    }

    fun showSwapReport(
        activity: Activity,
        report: JSONObject,
        retryableIds: List<String> = emptyList(),
        onRotateTested: ((List<String>) -> Unit)? = null,
        onRetryFailed: ((List<String>) -> Unit)? = null
    ) {
        createSheet(activity) { box ->
            val d = { v: Int -> ObexTheme.dp(activity, v) }
            val dryRun = report.optBoolean("dryRun")
            val ok = report.optInt("succeeded")
            val fail = report.optInt("failed")
            val skipped = report.optInt("skipped")
            val titleText = when {
                dryRun && fail == 0 -> "$ok ready"
                dryRun -> "$fail failed"
                fail > 0 && ok == 0 -> "$fail failed"
                fail > 0 -> "$ok rotated · $fail failed"
                else -> "$ok rotated"
            }

            box.setPadding(d(24), d(18), d(24), d(24))
            box.addView(TextView(activity).apply {
                text = titleText
                setTextColor(if (fail > 0) ObexTheme.ember else ObexTheme.ink)
                setTextSize(TypedValue.COMPLEX_UNIT_SP, 19f)
                typeface = ObexTheme.fontMedium
            })
            val profLabel = ObexTheme.profileDisplayName(report.optString("profileName"))
            val sub = buildString {
                if (dryRun) append("Dry run · ")
                append(profLabel)
                if (skipped > 0) append(" · $skipped skipped")
            }
            box.addView(TextView(activity).apply {
                text = sub
                setTextColor(ObexTheme.inkMute)
                setTextSize(TypedValue.COMPLEX_UNIT_SP, 13f)
                setPadding(0, d(4), 0, d(14))
            })

            val scroll = ScrollView(activity)
            val list = LinearLayout(activity).apply { orientation = LinearLayout.VERTICAL }
            val arr = report.optJSONArray("results")
            val passedIds = mutableListOf<String>()
            var shown = 0
            if (arr != null) {
                for (i in 0 until arr.length()) {
                    val r = arr.getJSONObject(i)
                    val st = r.optString("status")
                    if (st == "skipped") continue
                    if (st == "ok") passedIds.add(r.optString("assetId"))
                    if (shown > 0) list.addView(ObexTheme.divider(activity))
                    shown++
                    val row = LinearLayout(activity).apply {
                        orientation = LinearLayout.VERTICAL
                        setPadding(0, d(10), 0, d(10))
                    }
                    val top = LinearLayout(activity).apply {
                        orientation = LinearLayout.HORIZONTAL
                        gravity = Gravity.CENTER_VERTICAL
                    }
                    top.addView(TextView(activity).apply {
                        text = r.optString("assetName")
                        setTextColor(ObexTheme.ink)
                        setTextSize(TypedValue.COMPLEX_UNIT_SP, 15f)
                        typeface = ObexTheme.fontMedium
                    }, LinearLayout.LayoutParams(0, LinearLayout.LayoutParams.WRAP_CONTENT, 1f))
                    top.addView(TextView(activity).apply {
                        text = if (st == "ok") "✓" else "!"
                        setTextColor(if (st == "ok") ObexTheme.live else ObexTheme.ember)
                        setTextSize(TypedValue.COMPLEX_UNIT_SP, 15f)
                        typeface = ObexTheme.fontMedium
                        setPadding(d(8), 0, 0, 0)
                    })
                    row.addView(top, ObexTheme.lpMatch())

                    val alg = "${ObexTheme.formatAlg(r.optString("beforeAlg"))} → ${ObexTheme.formatAlg(r.optString("afterAlg"))}"
                    val detailText = when {
                        st != "ok" -> humanError(r.optString("error", r.optString("detail")))
                        dryRun -> alg
                        else -> alg
                    }
                    row.addView(TextView(activity).apply {
                        text = detailText
                        setTextColor(if (st == "ok") ObexTheme.inkMute else ObexTheme.ember)
                        setTextSize(TypedValue.COMPLEX_UNIT_SP, 12f)
                        typeface = ObexTheme.fontMono
                        setPadding(0, d(3), 0, 0)
                    })
                    list.addView(row)
                }
            }
            if (shown == 0) {
                list.addView(TextView(activity).apply {
                    text = "No automated items ran"
                    setTextColor(ObexTheme.inkMute)
                    setTextSize(TypedValue.COMPLEX_UNIT_SP, 14f)
                    setPadding(0, d(8), 0, d(8))
                })
            }
            scroll.addView(list)
            val maxH = (activity.resources.displayMetrics.heightPixels * 0.42f).toInt()
            box.addView(scroll, LinearLayout.LayoutParams(LinearLayout.LayoutParams.MATCH_PARENT, if (shown > 5) maxH else LinearLayout.LayoutParams.WRAP_CONTENT))

            if (dryRun && fail == 0 && passedIds.isNotEmpty() && onRotateTested != null) {
                val ctaLabel = if (passedIds.size == 1) "Rotate" else "Rotate ${passedIds.size}"
                box.addView(ObexTheme.ctaButton(activity, ctaLabel, ObexTheme.ember, ObexTheme.ink) {
                    (box.tag as? Dialog)?.dismiss()
                    onRotateTested(passedIds)
                }, ObexTheme.lpMatch(top = d(16)))
            } else if (retryableIds.isNotEmpty() && onRetryFailed != null) {
                val retryLabel = if (retryableIds.size == 1) "Retry" else "Retry ${retryableIds.size}"
                box.addView(ObexTheme.ctaButton(activity, retryLabel, ObexTheme.ember, ObexTheme.ink) {
                    (box.tag as? Dialog)?.dismiss()
                    onRetryFailed(retryableIds)
                }, ObexTheme.lpMatch(top = d(16)))
            }
        }.show()
    }

    private fun humanError(raw: String): String {
        val m = raw.lowercase()
        return when {
            "stagedpubpath" in m -> "Generate a local SSH key first"
            "429" in m || "rate limit" in m -> "Rate limited · try again"
            "401" in m || "403" in m || "unauthorized" in m || "not logged in" in m -> "Sign-in required"
            "cancelled" in m -> "Cancelled"
            "not found" in m -> "CLI not installed on host"
            else -> raw.substringAfterLast("obex: ").trim().ifBlank { "Rotation failed" }
        }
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

    private fun sheetRow(
        activity: Activity,
        label: String,
        color: Int,
        enabled: Boolean,
        onClick: (Dialog) -> Unit
    ): TextView {
        val d = { v: Int -> ObexTheme.dp(activity, v) }
        return TextView(activity).apply {
            text = label
            setTextColor(color)
            setTextSize(TypedValue.COMPLEX_UNIT_SP, 15f)
            gravity = Gravity.CENTER_VERTICAL
            minimumHeight = d(52)
            isEnabled = enabled
            setOnClickListener {
                val dlg = (parent as? View)?.tag as? Dialog
                if (dlg != null) onClick(dlg)
            }
        }
    }
}
