package dev.obex.mobile

import android.app.Activity
import android.app.Dialog
import android.graphics.drawable.GradientDrawable
import android.util.TypedValue
import android.view.Gravity
import android.view.View
import android.widget.LinearLayout
import android.widget.ScrollView
import android.widget.TextView

object PolicySheet {
    private data class LevelOption(
        val id: String,
        val title: String,
        val subtitle: String,
        val accent: Int,
        val fillTint: Int,
        val lastResort: Boolean = false
    )

    fun updateHomeSelector(
        activity: Activity,
        bar: LinearLayout,
        dot: View,
        nameView: TextView,
        switchView: TextView,
        profileId: String
    ) {
        val accent = ObexTheme.profileAccentColor(profileId)
        val isEmergency = profileId == "symmetric-lockdown"
        val border = if (profileId == "pq-hybrid-2026") ObexTheme.hairline else accent
        val fill = if (isEmergency) ObexTheme.emberTint else ObexTheme.surfaceMuted
        bar.background = ObexTheme.borderedBg(activity, fill, border, radiusDp = 12, strokeDp = 1)
        (dot.background as? GradientDrawable)?.setColor(if (profileId == "pq-hybrid-2026") ObexTheme.live else accent)
        nameView.text = ObexTheme.profileDisplayName(profileId)
        nameView.setTextColor(if (isEmergency) ObexTheme.ember else ObexTheme.ink)
        switchView.setTextColor(if (isEmergency) ObexTheme.ember else ObexTheme.inkDim)
    }

    fun show(
        activity: Activity,
        currentProfile: String,
        items: List<InventoryItem>,
        onSelect: (String) -> Unit
    ) {
        val rsaCount = items.count { InventoryParser.isRsaAlg(it.currentAlg) }
        val pubKeyCount = items.count { InventoryParser.isPublicKeyAlg(it.currentAlg) }
        val rsaDesc = if (rsaCount > 0) {
            "Flags all $rsaCount legacy RSA ${if (rsaCount == 1) "key" else "keys"} for immediate replacement."
        } else {
            "Flags all legacy RSA keys for immediate replacement."
        }
        val pqDesc = if (pubKeyCount > 0) {
            "Upgrades $pubKeyCount older ${if (pubKeyCount == 1) "key" else "keys"} to quantum-resistant protection."
        } else {
            "Upgrades older keys to quantum-resistant protection."
        }
        val modes = listOf(
            LevelOption(
                id = "pq-hybrid-2026",
                title = "Normal",
                subtitle = "Everyday safety. Replaces old weak keys and keeps modern ones.",
                accent = ObexTheme.ink,
                fillTint = ObexTheme.inkTint
            ),
            LevelOption(
                id = "rsa-evict-2026",
                title = "Replace RSA",
                subtitle = rsaDesc,
                accent = ObexTheme.cool,
                fillTint = ObexTheme.coolTint
            ),
            LevelOption(
                id = "pqc-evict-2026",
                title = "Quantum-ready",
                subtitle = pqDesc,
                accent = ObexTheme.warn,
                fillTint = ObexTheme.warnTint
            ),
            LevelOption(
                id = "symmetric-lockdown",
                title = "Emergency lockdown",
                subtitle = "Use only if all public-key encryption is broken. Locks down to private shared secrets.",
                accent = ObexTheme.ember,
                fillTint = ObexTheme.emberTint,
                lastResort = true
            )
        )

        ObexSheet.createSheet(activity) { box ->
            val d = { v: Int -> ObexTheme.dp(activity, v) }
            box.setPadding(d(22), d(16), d(22), d(22))
            box.addView(TextView(activity).apply {
                text = "Protection level"
                setTextColor(ObexTheme.ink)
                setTextSize(TypedValue.COMPLEX_UNIT_SP, 19f)
                typeface = ObexTheme.fontMedium
                setPadding(0, 0, 0, d(4))
            })
            box.addView(TextView(activity).apply {
                text = "Pick how strict Obex should be when checking your keys. Nothing rotates until you confirm."
                setTextColor(ObexTheme.inkDim)
                setTextSize(TypedValue.COMPLEX_UNIT_SP, 13f)
                setPadding(0, 0, 0, d(14))
            })

            val scroll = ScrollView(activity).apply { isVerticalScrollBarEnabled = false }
            val list = LinearLayout(activity).apply { orientation = LinearLayout.VERTICAL }
            modes.forEachIndexed { idx, opt ->
                val active = opt.id == currentProfile
                val card = buildModeButton(activity, opt, active) {
                    (box.tag as? Dialog)?.dismiss()
                    if (!active) onSelect(opt.id)
                }
                list.addView(card, ObexTheme.lpMatch(bottom = if (idx < modes.lastIndex) d(10) else 0))
            }
            scroll.addView(list)
            box.addView(scroll, ObexTheme.lpMatch())
        }.show()
    }

    private fun buildModeButton(
        activity: Activity,
        opt: LevelOption,
        active: Boolean,
        onClick: () -> Unit
    ): LinearLayout {
        val d = { v: Int -> ObexTheme.dp(activity, v) }
        val strokeColor = when {
            opt.lastResort -> ObexTheme.ember
            active -> opt.accent
            else -> ObexTheme.hairline
        }
        val fillColor = when {
            opt.lastResort -> ObexTheme.emberTint
            active -> opt.fillTint
            else -> ObexTheme.surfaceMuted
        }
        val strokeWidth = if (active || opt.lastResort) 2 else 1

        val card = LinearLayout(activity).apply {
            orientation = LinearLayout.VERTICAL
            isClickable = true
            isFocusable = true
            minimumHeight = d(78)
            setPadding(d(16), d(14), d(16), d(14))
            background = ObexTheme.borderedBg(activity, fillColor, strokeColor, radiusDp = 12, strokeDp = strokeWidth)
            setOnClickListener { onClick() }
        }

        val topRow = LinearLayout(activity).apply {
            orientation = LinearLayout.HORIZONTAL
            gravity = Gravity.CENTER_VERTICAL
        }
        val dot = View(activity).apply {
            background = GradientDrawable().apply {
                shape = GradientDrawable.OVAL
                setColor(if (opt.id == "pq-hybrid-2026") ObexTheme.live else opt.accent)
            }
        }
        topRow.addView(dot, LinearLayout.LayoutParams(d(9), d(9)).apply { rightMargin = d(10) })

        val titleColor = if (opt.lastResort) ObexTheme.ember else ObexTheme.ink
        topRow.addView(TextView(activity).apply {
            text = opt.title
            setTextColor(titleColor)
            setTextSize(TypedValue.COMPLEX_UNIT_SP, 16f)
            typeface = ObexTheme.fontMedium
        }, LinearLayout.LayoutParams(0, LinearLayout.LayoutParams.WRAP_CONTENT, 1f))

        when {
            active -> {
                topRow.addView(TextView(activity).apply {
                    text = "Active ✓"
                    setTextColor(if (opt.lastResort) ObexTheme.ember else opt.accent)
                    setTextSize(TypedValue.COMPLEX_UNIT_SP, 12f)
                    typeface = ObexTheme.fontMedium
                    setPadding(d(8), d(3), d(8), d(3))
                    background = ObexTheme.roundedBg(activity, ObexTheme.sheetBg, 8)
                })
            }
            opt.lastResort -> {
                topRow.addView(TextView(activity).apply {
                    text = "LAST RESORT ›"
                    setTextColor(ObexTheme.ember)
                    setTextSize(TypedValue.COMPLEX_UNIT_SP, 11f)
                    typeface = ObexTheme.fontMono
                })
            }
            else -> {
                topRow.addView(TextView(activity).apply {
                    text = "›"
                    setTextColor(ObexTheme.inkDim)
                    setTextSize(TypedValue.COMPLEX_UNIT_SP, 20f)
                })
            }
        }
        card.addView(topRow, ObexTheme.lpMatch())

        card.addView(TextView(activity).apply {
            text = opt.subtitle
            setTextColor(ObexTheme.inkDim)
            setTextSize(TypedValue.COMPLEX_UNIT_SP, 13f)
            setPadding(d(19), d(6), 0, 0)
        }, ObexTheme.lpMatch())

        return card
    }
}
