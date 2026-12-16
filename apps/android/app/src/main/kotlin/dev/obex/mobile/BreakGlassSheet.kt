package dev.obex.mobile

import android.app.Activity
import android.util.TypedValue
import android.view.Gravity
import android.view.View
import android.widget.Button
import android.widget.LinearLayout
import android.widget.TextView
import org.json.JSONObject
import java.text.SimpleDateFormat
import java.util.Date
import java.util.Locale
import java.util.concurrent.ExecutorService

object BreakGlassSheet {
    fun show(
        activity: Activity,
        io: ExecutorService,
        rotatableCount: Int,
        nodeConnected: Boolean,
        onRunFullCycle: (paceSeconds: Int, dryRun: Boolean, immediate: Boolean) -> Unit,
        onApproveOnNode: (String, String, (Boolean, String) -> Unit) -> Unit,
        onSyncFromNode: ((Boolean) -> Unit) -> Unit,
        showToast: (String) -> Unit
    ) {
        val d = { v: Int -> ObexTheme.dp(activity, v) }
        lateinit var listBox: LinearLayout
        lateinit var syncBanner: TextView
        lateinit var syncBtn: Button
        lateinit var vaultBtn: Button
        lateinit var sheetBox: LinearLayout
        var syncing = false

        fun setBanner(msg: String, color: Int) {
            syncBanner.text = msg
            syncBanner.setTextColor(color)
            syncBanner.visibility = if (msg.isBlank()) View.GONE else View.VISIBLE
        }

        fun renderPlaybooks() {
            val creds = VaultStore.listCredentials(activity).map { it.id }.toSet()
            vaultBtn.text = "Saved cloud tokens (${creds.size})"
            listBox.removeAllViews()
            val playbooks = VaultStore.loadCachedPlaybooks(activity)
            if (playbooks.isEmpty()) {
                listBox.addView(buildEmptySetupCard(activity))
                return
            }
            playbooks.forEachIndexed { idx, pbWrap ->
                if (idx > 0) listBox.addView(ObexTheme.divider(activity))
                listBox.addView(buildPlaybookRow(activity, pbWrap, creds) {
                    PlaybookDetailSheet.show(activity, io, pbWrap, creds, onApproveOnNode, showToast) {
                        onSyncFromNode {
                            if (sheetBox.isAttachedToWindow) renderPlaybooks()
                        }
                    }
                })
            }
        }

        fun runSync(userInitiated: Boolean) {
            if (syncing) return
            syncing = true
            val startedAt = System.currentTimeMillis()
            syncBtn.text = "Syncing…"
            ObexTheme.styleCta(activity, syncBtn, ObexTheme.ink, ObexTheme.inkDark, false)
            if (userInitiated) setBanner("● Syncing kill-switches from computer…", ObexTheme.warn)
            onSyncFromNode { ok ->
                val remaining = if (userInitiated) (260L - (System.currentTimeMillis() - startedAt)).coerceAtLeast(0L) else 0L
                val finish = {
                    if (sheetBox.isAttachedToWindow) {
                        syncing = false
                        syncBtn.text = "Sync kill-switches"
                        ObexTheme.styleCta(activity, syncBtn, ObexTheme.surfaceMuted, ObexTheme.ink, true)
                        renderPlaybooks()
                        val count = VaultStore.loadCachedPlaybooks(activity).size
                        val nowStr = SimpleDateFormat("h:mm:ss a", Locale.US).format(Date())
                        when {
                            ok && count > 0 -> setBanner("✓ Synced $count kill-${if (count == 1) "switch" else "switches"} · $nowStr", ObexTheme.live)
                            ok -> setBanner("Connected — no kill-switches created on computer yet", ObexTheme.inkDim)
                            else -> setBanner("! Offline — showing $count saved on phone", ObexTheme.ember)
                        }
                    }
                }
                if (remaining > 0L) sheetBox.postDelayed(finish, remaining) else finish()
            }
        }

        ObexSheet.createSheet(activity) { box ->
            sheetBox = box
            box.setPadding(d(22), d(16), d(22), d(22))
            box.addView(TextView(activity).apply {
                text = "Break glass"
                setTextColor(ObexTheme.ink)
                setTextSize(TypedValue.COMPLEX_UNIT_SP, 19f)
                typeface = ObexTheme.fontMedium
            }, ObexTheme.lpMatch(bottom = d(4)))

            box.addView(TextView(activity).apply {
                text = "Run a rate-limited full-cycle key rotation, or fire offline cloud kill-switches."
                setTextColor(ObexTheme.inkDim)
                setTextSize(TypedValue.COMPLEX_UNIT_SP, 13f)
            }, ObexTheme.lpMatch(bottom = d(10)))

            val scroll = ObexTheme.boundedScrollView(activity, 0.62f)
            val scrollContent = LinearLayout(activity).apply { orientation = LinearLayout.VERTICAL }

            scrollContent.addView(
                buildFullCycleCard(activity, rotatableCount, nodeConnected) { pace, dry, imm ->
                    (box.tag as? android.app.Dialog)?.dismiss()
                    onRunFullCycle(pace, dry, imm)
                },
                ObexTheme.lpMatch(bottom = d(14))
            )

            scrollContent.addView(ObexTheme.divider(activity), ObexTheme.lpMatch(bottom = d(12)))
            scrollContent.addView(TextView(activity).apply {
                text = "Offline cloud kill-switches"
                setTextColor(ObexTheme.ink)
                setTextSize(TypedValue.COMPLEX_UNIT_SP, 15f)
                typeface = ObexTheme.fontMedium
            }, ObexTheme.lpMatch(bottom = d(2)))
            scrollContent.addView(TextView(activity).apply {
                text = "Revoke cloud accounts & servers straight from this phone — even if your computer is offline."
                setTextColor(ObexTheme.inkMute)
                setTextSize(TypedValue.COMPLEX_UNIT_SP, 12f)
            }, ObexTheme.lpMatch(bottom = d(8)))

            syncBanner = TextView(activity).apply {
                setTextSize(TypedValue.COMPLEX_UNIT_SP, 12f)
                typeface = ObexTheme.fontMono
                setPadding(d(10), d(7), d(10), d(7))
                background = ObexTheme.roundedBg(activity, ObexTheme.surfaceMuted, 8)
                visibility = View.GONE
            }
            scrollContent.addView(syncBanner, ObexTheme.lpMatch(bottom = d(8)))

            listBox = LinearLayout(activity).apply { orientation = LinearLayout.VERTICAL }
            scrollContent.addView(listBox, ObexTheme.lpMatch(bottom = d(12)))

            syncBtn = ObexTheme.ctaButton(activity, "Sync kill-switches", ObexTheme.surfaceMuted, ObexTheme.ink) {
                runSync(userInitiated = true)
            }
            scrollContent.addView(syncBtn, ObexTheme.lpMatch(bottom = d(8)))

            vaultBtn = ObexTheme.ctaButton(activity, "Saved cloud tokens (0)", ObexTheme.surfaceMuted, ObexTheme.ink) {
                VaultSheet.show(activity, io, showToast) { renderPlaybooks() }
            }
            scrollContent.addView(vaultBtn, ObexTheme.lpMatch())

            scroll.addView(scrollContent)
            box.addView(scroll, ObexTheme.lpMatch())

            renderPlaybooks()
            if (VaultStore.loadCachedPlaybooks(activity).isEmpty()) {
                box.post {
                    if (box.isAttachedToWindow) runSync(userInitiated = false)
                }
            }
        }.show()
    }

    private fun buildFullCycleCard(
        activity: Activity,
        rotatableCount: Int,
        nodeConnected: Boolean,
        onStart: (paceSeconds: Int, dryRun: Boolean, immediate: Boolean) -> Unit
    ): LinearLayout {
        val d = { v: Int -> ObexTheme.dp(activity, v) }
        var paceSeconds = 5
        var immediate = false
        val paceChips = mutableListOf<Pair<Int, TextView>>()
        lateinit var etaView: TextView
        lateinit var immCheck: TextView
        lateinit var immNote: TextView

        fun formatEta(count: Int, pace: Int): String {
            if (count <= 0) return "No one-tap rotatable keys discovered yet"
            val totalSecs = count * 2 + (count - 1).coerceAtLeast(0) * pace
            val mins = totalSecs / 60
            val secs = totalSecs % 60
            val dur = if (mins > 0) "~${mins}m ${secs}s" else "~${secs}s"
            return "Serial per broker · ${pace}s between keys · $dur · zero-downtime rollover"
        }

        fun refreshPaceUi() {
            paceChips.forEach { (sec, tv) ->
                val active = sec == paceSeconds
                tv.setTextColor(if (active) ObexTheme.inkDark else ObexTheme.inkDim)
                tv.background = ObexTheme.roundedBg(activity, if (active) ObexTheme.ink else ObexTheme.sheetBg, 8)
            }
            etaView.text = formatEta(rotatableCount, paceSeconds)
        }

        val card = LinearLayout(activity).apply {
            orientation = LinearLayout.VERTICAL
            setPadding(d(16), d(14), d(16), d(14))
            background = ObexTheme.borderedBg(
                activity,
                if (rotatableCount > 0) ObexTheme.emberTint else ObexTheme.surfaceMuted,
                if (rotatableCount > 0) ObexTheme.ember else ObexTheme.hairline,
                radiusDp = 12,
                strokeDp = 1
            )
        }

        val topRow = LinearLayout(activity).apply {
            orientation = LinearLayout.HORIZONTAL
            gravity = Gravity.CENTER_VERTICAL
        }
        topRow.addView(TextView(activity).apply {
            text = "Full-cycle key rotation"
            setTextColor(ObexTheme.ink)
            setTextSize(TypedValue.COMPLEX_UNIT_SP, 16f)
            typeface = ObexTheme.fontMedium
        }, LinearLayout.LayoutParams(0, LinearLayout.LayoutParams.WRAP_CONTENT, 1f))
        topRow.addView(TextView(activity).apply {
            text = "$rotatableCount ${if (rotatableCount == 1) "KEY" else "KEYS"}"
            setTextColor(if (rotatableCount > 0) ObexTheme.warn else ObexTheme.inkMute)
            setTextSize(TypedValue.COMPLEX_UNIT_SP, 10f)
            typeface = ObexTheme.fontMono
            setPadding(d(7), d(3), d(7), d(3))
            background = ObexTheme.roundedBg(activity, ObexTheme.sheetBg, 8)
        })
        card.addView(topRow, ObexTheme.lpMatch(bottom = d(4)))

        etaView = TextView(activity).apply {
            text = formatEta(rotatableCount, paceSeconds)
            setTextColor(ObexTheme.inkDim)
            setTextSize(TypedValue.COMPLEX_UNIT_SP, 12f)
        }
        card.addView(etaView, ObexTheme.lpMatch(bottom = d(10)))

        val paceRow = LinearLayout(activity).apply {
            orientation = LinearLayout.HORIZONTAL
            gravity = Gravity.CENTER_VERTICAL
        }
        paceRow.addView(TextView(activity).apply {
            text = "Pace:"
            setTextColor(ObexTheme.inkMute)
            setTextSize(TypedValue.COMPLEX_UNIT_SP, 12f)
            setPadding(0, 0, d(8), 0)
        })
        listOf(3, 5, 10).forEachIndexed { idx, sec ->
            val chip = TextView(activity).apply {
                text = "${sec}s"
                setTextSize(TypedValue.COMPLEX_UNIT_SP, 12f)
                typeface = ObexTheme.fontMono
                setPadding(d(12), d(6), d(12), d(6))
                setOnClickListener {
                    paceSeconds = sec
                    refreshPaceUi()
                }
            }
            paceChips.add(sec to chip)
            paceRow.addView(chip, LinearLayout.LayoutParams(
                LinearLayout.LayoutParams.WRAP_CONTENT,
                LinearLayout.LayoutParams.WRAP_CONTENT
            ).apply { if (idx > 0) leftMargin = d(6) })
        }
        card.addView(paceRow, ObexTheme.lpMatch(bottom = d(10)))

        val immRow = LinearLayout(activity).apply {
            orientation = LinearLayout.HORIZONTAL
            gravity = Gravity.CENTER_VERTICAL
            isClickable = true
            isFocusable = true
            setPadding(0, d(4), 0, d(8))
        }
        immCheck = InventoryRow.buildCheckBox(activity, checked = false, partial = false)
        immNote = TextView(activity).apply {
            text = "Breach revoke (skip rollover grace)"
            setTextColor(ObexTheme.inkDim)
            setTextSize(TypedValue.COMPLEX_UNIT_SP, 12f)
            setPadding(d(10), 0, 0, 0)
        }
        immRow.addView(immCheck, LinearLayout.LayoutParams(d(18), d(18)))
        immRow.addView(immNote, LinearLayout.LayoutParams(0, LinearLayout.LayoutParams.WRAP_CONTENT, 1f))
        immRow.setOnClickListener {
            immediate = !immediate
            val next = InventoryRow.buildCheckBox(activity, checked = immediate, partial = false)
            immCheck.text = next.text
            immCheck.setTextColor(next.currentTextColor)
            immCheck.background = next.background
            immNote.setTextColor(if (immediate) ObexTheme.ember else ObexTheme.inkDim)
            immNote.text = if (immediate) "Breach revoke ON — clears _PREVIOUS immediately" else "Breach revoke (skip rollover grace)"
        }
        card.addView(immRow, ObexTheme.lpMatch(bottom = d(6)))

        val canRun = nodeConnected && rotatableCount > 0
        val runLabel = when {
            !nodeConnected -> "Connect to computer to run"
            rotatableCount <= 0 -> "No rotatable keys"
            else -> "Rotate all $rotatableCount keys (paced)"
        }
        val runBtn = ObexTheme.ctaButton(activity, runLabel, ObexTheme.ember, ObexTheme.ink) {
            onStart(paceSeconds, false, immediate)
        }
        ObexTheme.styleCta(activity, runBtn, ObexTheme.ember, ObexTheme.ink, canRun)
        card.addView(runBtn, ObexTheme.lpMatch(bottom = d(6)))

        if (canRun) {
            card.addView(TextView(activity).apply {
                text = "Test full cycle first (dry run)"
                setTextColor(ObexTheme.inkDim)
                setTextSize(TypedValue.COMPLEX_UNIT_SP, 13f)
                typeface = ObexTheme.fontMedium
                gravity = Gravity.CENTER
                minimumHeight = d(40)
                setOnClickListener { onStart(paceSeconds, true, immediate) }
            }, ObexTheme.lpMatch())
        }
        refreshPaceUi()
        return card
    }

    private fun buildEmptySetupCard(activity: Activity): LinearLayout {
        val d = { v: Int -> ObexTheme.dp(activity, v) }
        val card = LinearLayout(activity).apply {
            orientation = LinearLayout.VERTICAL
            setPadding(d(16), d(14), d(16), d(14))
            background = ObexTheme.borderedBg(activity, ObexTheme.surfaceMuted, ObexTheme.hairline, radiusDp = 12, strokeDp = 1)
        }
        card.addView(TextView(activity).apply {
            text = "How to set up (3 quick steps)"
            setTextColor(ObexTheme.ink)
            setTextSize(TypedValue.COMPLEX_UNIT_SP, 14f)
            typeface = ObexTheme.fontMedium
        }, ObexTheme.lpMatch(bottom = d(10)))

        val steps = listOf(
            "1" to ("Create a kill-switch on your computer" to "Run obex playbook scaffold in your terminal to choose which cloud accounts to lock."),
            "2" to ("Sync it to this phone" to "Tap Sync from computer below to copy it here."),
            "3" to ("Lock it with biometrics" to "Approve once on this phone so it works even offline.")
        )
        steps.forEachIndexed { idx, (num, copy) ->
            val row = LinearLayout(activity).apply {
                orientation = LinearLayout.HORIZONTAL
                gravity = Gravity.TOP
            }
            row.addView(TextView(activity).apply {
                text = num
                setTextColor(ObexTheme.ink)
                setTextSize(TypedValue.COMPLEX_UNIT_SP, 12f)
                typeface = ObexTheme.fontMono
                gravity = Gravity.CENTER
                background = ObexTheme.roundedBg(activity, ObexTheme.sheetBg, 10)
            }, LinearLayout.LayoutParams(d(22), d(22)).apply { rightMargin = d(10); topMargin = d(1) })
            val col = LinearLayout(activity).apply { orientation = LinearLayout.VERTICAL }
            col.addView(TextView(activity).apply {
                text = copy.first
                setTextColor(ObexTheme.ink)
                setTextSize(TypedValue.COMPLEX_UNIT_SP, 13f)
                typeface = ObexTheme.fontMedium
            })
            col.addView(TextView(activity).apply {
                text = copy.second
                setTextColor(ObexTheme.inkDim)
                setTextSize(TypedValue.COMPLEX_UNIT_SP, 12f)
                setPadding(0, d(2), 0, 0)
            })
            row.addView(col, LinearLayout.LayoutParams(0, LinearLayout.LayoutParams.WRAP_CONTENT, 1f))
            card.addView(row, ObexTheme.lpMatch(bottom = if (idx < steps.lastIndex) d(10) else 0))
        }
        return card
    }

    private fun buildPlaybookRow(
        activity: Activity,
        pbWrap: JSONObject,
        credIds: Set<String>,
        onClick: () -> Unit
    ): View {
        val d = { v: Int -> ObexTheme.dp(activity, v) }
        val pb = BreakGlassExecutor.parseCanonical(pbWrap) ?: pbWrap
        val tier = pb.optString("tier", "phone-direct")
        val armedOnPhone = BreakGlassExecutor.isPlaybookArmed(activity, pbWrap)
        val missingCreds = BreakGlassExecutor.requiredCredRefs(pbWrap).filter { it !in credIds }
        val (badge, badgeColor) = when {
            tier == "portal-checklist" -> "CHECKLIST" to ObexTheme.inkDim
            !armedOnPhone -> "NEEDS APPROVAL" to ObexTheme.warn
            missingCreds.isNotEmpty() -> "NEEDS TOKEN" to ObexTheme.warn
            else -> "READY" to ObexTheme.live
        }

        return LinearLayout(activity).apply {
            orientation = LinearLayout.VERTICAL
            isClickable = true
            isFocusable = true
            setPadding(0, d(11), 0, d(11))
            setOnClickListener { onClick() }

            val top = LinearLayout(activity).apply {
                orientation = LinearLayout.HORIZONTAL
                gravity = Gravity.CENTER_VERTICAL
            }
            top.addView(TextView(activity).apply {
                text = pb.optString("name", pb.optString("id"))
                setTextColor(ObexTheme.ink)
                setTextSize(TypedValue.COMPLEX_UNIT_SP, 15f)
                typeface = ObexTheme.fontMedium
            }, LinearLayout.LayoutParams(0, LinearLayout.LayoutParams.WRAP_CONTENT, 1f))
            top.addView(TextView(activity).apply {
                text = badge
                setTextColor(badgeColor)
                setTextSize(TypedValue.COMPLEX_UNIT_SP, 10f)
                typeface = ObexTheme.fontMono
                setPadding(d(7), d(3), d(7), d(3))
                background = ObexTheme.roundedBg(activity, ObexTheme.surfaceMuted, 8)
            })
            top.addView(TextView(activity).apply {
                text = "›"
                setTextColor(ObexTheme.inkDim)
                setTextSize(TypedValue.COMPLEX_UNIT_SP, 18f)
                setPadding(d(8), 0, 0, 0)
            })
            addView(top, ObexTheme.lpMatch())

            val stepsCount = pb.optJSONArray("steps")?.length() ?: 0
            val scenario = pb.optString("scenario").replace('-', ' ')
            val tierLabel = if (tier == "portal-checklist") "Manual checklist" else "Runs from phone"
            addView(TextView(activity).apply {
                text = "$scenario  ·  $stepsCount step${if (stepsCount == 1) "" else "s"}  ·  $tierLabel"
                setTextColor(ObexTheme.inkMute)
                setTextSize(TypedValue.COMPLEX_UNIT_SP, 12f)
                typeface = ObexTheme.fontMono
            }, ObexTheme.lpMatch(top = d(3)))
        }
    }
}
