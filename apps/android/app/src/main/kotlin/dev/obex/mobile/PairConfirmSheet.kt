package dev.obex.mobile

import android.app.Activity
import android.content.Intent
import android.util.TypedValue
import android.widget.LinearLayout
import android.widget.TextView

object PairConfirmSheet {
    fun handleIntent(
        activity: Activity,
        intent: Intent?,
        currentNode: PairedNode?,
        onProceed: (String) -> Unit,
        onError: (String) -> Unit
    ) {
        if (intent == null || (intent.flags and Intent.FLAG_ACTIVITY_LAUNCHED_FROM_HISTORY) != 0) return
        val raw = intent.dataString?.trim() ?: return
        if (!raw.startsWith("obex://pair", ignoreCase = true)) return
        intent.data = null
        val invite = try {
            PairingStore.parseInvite(raw)
        } catch (e: Exception) {
            onError(e.message ?: "Invalid pairing link")
            return
        }
        if (currentNode == null) {
            onProceed(raw)
            return
        }
        show(activity, currentNode, invite) { onProceed(raw) }
    }

    fun show(
        activity: Activity,
        currentNode: PairedNode,
        invite: PairingInvite,
        onConfirm: () -> Unit
    ) {
        ObexSheet.createSheet(activity) { box ->
            val d = { v: Int -> ObexTheme.dp(activity, v) }
            box.setPadding(d(24), d(18), d(24), d(24))
            box.addView(TextView(activity).apply {
                text = "Replace paired node?"
                setTextColor(ObexTheme.ink)
                setTextSize(TypedValue.COMPLEX_UNIT_SP, 17f)
                typeface = ObexTheme.fontMedium
                setPadding(0, 0, 0, d(6))
            })
            box.addView(TextView(activity).apply {
                text = "This link wants to replace your connected Obex node. Only continue if you generated it on your own machine."
                setTextColor(ObexTheme.inkDim)
                setTextSize(TypedValue.COMPLEX_UNIT_SP, 13f)
                setPadding(0, 0, 0, d(12))
            })
            val rows = listOf(
                "Current node" to "${currentNode.host}\nsha256:${currentNode.spkiPinHex.take(12)}…",
                "New node" to "${invite.host}\nsha256:${invite.spkiPinHex.take(12)}…"
            )
            rows.forEachIndexed { idx, (label, value) ->
                if (idx > 0) box.addView(ObexTheme.divider(activity))
                val r = LinearLayout(activity).apply {
                    orientation = LinearLayout.VERTICAL
                    setPadding(0, d(8), 0, d(8))
                }
                r.addView(TextView(activity).apply {
                    text = label
                    setTextColor(ObexTheme.inkMute)
                    setTextSize(TypedValue.COMPLEX_UNIT_SP, 12f)
                })
                r.addView(TextView(activity).apply {
                    text = value
                    setTextColor(if (label == "New node") ObexTheme.warn else ObexTheme.ink)
                    setTextSize(TypedValue.COMPLEX_UNIT_SP, 13f)
                    typeface = ObexTheme.fontMono
                })
                box.addView(r, ObexTheme.lpMatch())
            }
            val actions = LinearLayout(activity).apply {
                orientation = LinearLayout.HORIZONTAL
                setPadding(0, d(16), 0, 0)
            }
            val cancelBtn = ObexTheme.ctaButton(activity, "Cancel", ObexTheme.surfaceMuted, ObexTheme.ink) {
                (box.tag as? android.app.Dialog)?.dismiss()
            }
            val confirmBtn = ObexTheme.ctaButton(activity, "Replace node", ObexTheme.ember, ObexTheme.ink) {
                (box.tag as? android.app.Dialog)?.dismiss()
                onConfirm()
            }
            actions.addView(cancelBtn, LinearLayout.LayoutParams(0, d(46), 1f).apply { marginEnd = d(6) })
            actions.addView(confirmBtn, LinearLayout.LayoutParams(0, d(46), 1f).apply { marginStart = d(6) })
            box.addView(actions, ObexTheme.lpMatch())
        }.show()
    }
}
