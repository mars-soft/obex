package dev.obex.mobile

import android.app.Activity
import android.app.Dialog
import android.util.TypedValue
import android.view.Gravity
import android.widget.LinearLayout
import android.widget.ScrollView
import android.widget.TextView
import org.json.JSONObject
import java.time.Duration
import java.time.Instant

object SwapReportSheet {
    fun show(
        activity: Activity,
        report: JSONObject,
        animate: Boolean = false,
        retryableIds: List<String> = emptyList(),
        onRotateTested: ((List<String>) -> Unit)? = null,
        onRetryFailed: ((List<String>) -> Unit)? = null
    ) {
        ObexSheet.createSheet(activity) { box ->
            val d = { v: Int -> ObexTheme.dp(activity, v) }
            val dryRun = report.optBoolean("dryRun")
            val ok = report.optInt("succeeded")
            val fail = report.optInt("failed")
            val skipped = report.optInt("skipped")
            val titleText = when {
                dryRun && fail == 0 -> "$ok ready to rotate"
                dryRun -> "$fail test failed"
                fail > 0 && ok == 0 -> "$fail failed"
                fail > 0 -> "$ok rotated · $fail failed"
                else -> "$ok rotated & verified"
            }

            box.setPadding(d(24), d(18), d(24), d(24))
            box.addView(TextView(activity).apply {
                text = titleText
                setTextColor(if (fail > 0) ObexTheme.ember else ObexTheme.ink)
                setTextSize(TypedValue.COMPLEX_UNIT_SP, 19f)
                typeface = ObexTheme.fontMedium
            })

            val profLabel = ObexTheme.profileDisplayName(report.optString("profileName"))
            val elapsed = formatElapsed(report.optString("startedAt"), report.optString("completedAt"))
            val sub = buildString {
                if (dryRun) append("Test run · ")
                append(profLabel)
                if (elapsed.isNotEmpty()) append(" · $elapsed")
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
                    list.addView(buildResultRow(activity, r, dryRun, animate && !dryRun && st == "ok"))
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
            val maxH = (activity.resources.displayMetrics.heightPixels * 0.48f).toInt()
            box.addView(scroll, LinearLayout.LayoutParams(
                LinearLayout.LayoutParams.MATCH_PARENT,
                if (shown > 4) maxH else LinearLayout.LayoutParams.WRAP_CONTENT
            ))

            if (dryRun && fail == 0 && passedIds.isNotEmpty() && onRotateTested != null) {
                val ctaLabel = if (passedIds.size == 1) "Rotate key" else "Rotate ${passedIds.size} keys"
                box.addView(ObexTheme.ctaButton(activity, ctaLabel, ObexTheme.ink, ObexTheme.inkDark) {
                    (box.tag as? Dialog)?.dismiss()
                    onRotateTested(passedIds)
                }, ObexTheme.lpMatch(top = d(16)))
            } else if (retryableIds.isNotEmpty() && onRetryFailed != null) {
                val retryLabel = if (retryableIds.size == 1) "Retry" else "Retry ${retryableIds.size}"
                box.addView(ObexTheme.ctaButton(activity, retryLabel, ObexTheme.ink, ObexTheme.inkDark) {
                    (box.tag as? Dialog)?.dismiss()
                    onRetryFailed(retryableIds)
                }, ObexTheme.lpMatch(top = d(16)))
            }
        }.show()
    }

    private fun buildResultRow(
        activity: Activity,
        r: JSONObject,
        dryRun: Boolean,
        animateCheck: Boolean
    ): LinearLayout {
        val d = { v: Int -> ObexTheme.dp(activity, v) }
        val st = r.optString("status")
        val beforeRaw = r.optString("beforeAlg")
        val afterRaw = r.optString("afterAlg")
        val sameAlg = beforeRaw.equals(afterRaw, ignoreCase = true)
        val newKeyId = r.optString("newKeyId")
        val rawDetail = r.optString("detail")

        val row = LinearLayout(activity).apply {
            orientation = LinearLayout.VERTICAL
            setPadding(0, d(12), 0, d(12))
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

        val badge = TextView(activity).apply {
            setTextSize(TypedValue.COMPLEX_UNIT_SP, 11f)
            typeface = ObexTheme.fontMono
            setPadding(d(8), d(4), d(8), d(4))
        }
        when {
            st != "ok" -> {
                badge.text = "! Failed"
                badge.setTextColor(ObexTheme.ember)
                badge.background = ObexTheme.roundedBg(activity, ObexTheme.emberTint, 8)
            }
            dryRun -> {
                badge.text = "✓ Ready"
                badge.setTextColor(ObexTheme.live)
                badge.background = ObexTheme.roundedBg(activity, ObexTheme.surfaceMuted, 8)
            }
            animateCheck -> {
                badge.text = if (sameAlg) "● Checking…" else "● Upgrading…"
                badge.setTextColor(if (sameAlg) ObexTheme.inkDim else ObexTheme.ember)
                badge.background = ObexTheme.roundedBg(
                    activity,
                    if (sameAlg) ObexTheme.surfaceMuted else ObexTheme.emberTint,
                    8
                )
                badge.postDelayed({
                    badge.animate().alpha(0.35f).setDuration(120L).withEndAction {
                        badge.text = "✓ Verified"
                        badge.setTextColor(ObexTheme.live)
                        badge.background = ObexTheme.roundedBg(activity, ObexTheme.surfaceMuted, 8)
                        badge.animate().alpha(1f).setDuration(180L).start()
                    }.start()
                }, 480L)
            }
            else -> {
                badge.text = "✓ Verified"
                badge.setTextColor(ObexTheme.live)
                badge.background = ObexTheme.roundedBg(activity, ObexTheme.surfaceMuted, 8)
            }
        }
        top.addView(badge, LinearLayout.LayoutParams(
            LinearLayout.LayoutParams.WRAP_CONTENT,
            LinearLayout.LayoutParams.WRAP_CONTENT
        ).apply { leftMargin = d(8) })
        row.addView(top, ObexTheme.lpMatch())

        val beforeLabel = ObexTheme.formatAlg(beforeRaw)
        val afterLabel = ObexTheme.formatAlg(afterRaw)
        val algLine = if (sameAlg && !dryRun && st == "ok") {
            "$beforeLabel → $afterLabel (fresh keypair)"
        } else {
            "$beforeLabel → $afterLabel"
        }
        row.addView(TextView(activity).apply {
            text = if (st == "ok") algLine else humanError(r.optString("error", rawDetail))
            setTextColor(if (st == "ok") ObexTheme.inkDim else ObexTheme.ember)
            setTextSize(TypedValue.COMPLEX_UNIT_SP, 12f)
            typeface = ObexTheme.fontMono
            setPadding(0, d(4), 0, 0)
        })

        if (st == "ok") {
            if (newKeyId.isNotBlank()) {
                row.addView(TextView(activity).apply {
                    text = "New key ID: $newKeyId"
                    setTextColor(ObexTheme.inkMute)
                    setTextSize(TypedValue.COMPLEX_UNIT_SP, 11f)
                    typeface = ObexTheme.fontMono
                    setPadding(0, d(3), 0, 0)
                })
            }
            val retireMode = r.optString("retireMode").lowercase()
            val retireTail = rawDetail.substringAfterLast(" -> ").lowercase()
            val stepsSummary = when {
                dryRun -> "Preflight check passed · no files changed"
                retireMode == "immediate" -> "Staged → Canary verified → Promoted → Old key revoked immediately"
                retireMode == "reencrypt" -> "Staged → Canary verified → Promoted → Old key kept until DB re-encrypt"
                retireMode == "ttl" -> "Staged → Canary verified → Promoted → Old key kept for TTL grace"
                retireMode == "retired" -> "Staged → Canary verified → Promoted → Old key retired"
                "immediately" in retireTail -> "Staged → Canary verified → Promoted → Old key revoked immediately"
                "re-encryption" in retireTail || "until confirmed" in retireTail ->
                    "Staged → Canary verified → Promoted → Old key kept until DB re-encrypt"
                "ttl grace" in retireTail || "verify-only" in retireTail || "decrypt-only" in retireTail ->
                    "Staged → Canary verified → Promoted → Old key kept for TTL grace"
                else -> "Staged → Canary verified → Promoted → Old key retired"
            }
            row.addView(TextView(activity).apply {
                text = stepsSummary
                setTextColor(ObexTheme.live)
                setTextSize(TypedValue.COMPLEX_UNIT_SP, 11f)
                setPadding(0, d(4), 0, 0)
            })
            if (rawDetail.isNotBlank() && !dryRun) {
                row.addView(TextView(activity).apply {
                    text = rawDetail
                    setTextColor(ObexTheme.inkMute)
                    setTextSize(TypedValue.COMPLEX_UNIT_SP, 11f)
                    setPadding(0, d(2), 0, 0)
                })
            }
        }
        return row
    }

    private fun formatElapsed(started: String, completed: String): String {
        if (started.isBlank() || completed.isBlank()) return ""
        return runCatching {
            val ms = Duration.between(Instant.parse(started), Instant.parse(completed)).toMillis().coerceAtLeast(1L)
            if (ms < 1000L) "verified in ${ms}ms" else String.format("verified in %.1fs", ms / 1000.0)
        }.getOrDefault("")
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
}
