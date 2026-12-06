package dev.obex.mobile

import android.app.Activity
import android.app.Dialog
import android.content.Intent
import android.net.Uri
import android.util.TypedValue
import android.view.View
import android.widget.Button
import android.widget.LinearLayout
import android.widget.TextView
import org.json.JSONArray
import org.json.JSONObject
import java.util.concurrent.ExecutorService

object PlaybookDetailSheet {
    fun show(
        activity: Activity,
        io: ExecutorService,
        pbWrap: JSONObject,
        credIds: Set<String>,
        onApproveOnNode: (String, String, (Boolean, String) -> Unit) -> Unit,
        showToast: (String) -> Unit,
        onRefresh: () -> Unit
    ) {
        val d = { v: Int -> ObexTheme.dp(activity, v) }
        val pb = BreakGlassExecutor.parseCanonical(pbWrap)
        if (pb == null) {
            showToast("Invalid kill-switch payload")
            return
        }
        val pbId = pb.optString("id")
        val pbName = pb.optString("name", pbId)
        val actualSha = BreakGlassExecutor.canonicalSha256(pbWrap)
        var armedOnPhone = BreakGlassExecutor.isPlaybookArmed(activity, pbWrap)
        val tier = pb.optString("tier", "phone-direct")
        val missing = BreakGlassExecutor.requiredCredRefs(pbWrap).filter { it !in credIds }

        ObexSheet.createSheet(activity) { box ->
            box.setPadding(d(22), d(16), d(22), d(22))
            box.addView(TextView(activity).apply {
                text = pbName
                setTextColor(ObexTheme.ink)
                setTextSize(TypedValue.COMPLEX_UNIT_SP, 18f)
                typeface = ObexTheme.fontMedium
            }, ObexTheme.lpMatch())

            val lockSubtitle = TextView(activity).apply {
                val lockLabel = if (armedOnPhone) "LOCKED ON PHONE" else "NOT LOCKED YET"
                text = "${pb.optString("scenario").replace('-', ' ')}  ·  $lockLabel"
                setTextColor(if (armedOnPhone) ObexTheme.live else ObexTheme.warn)
                setTextSize(TypedValue.COMPLEX_UNIT_SP, 11f)
                typeface = ObexTheme.fontMono
            }
            box.addView(lockSubtitle, ObexTheme.lpMatch(top = d(3), bottom = d(8)))

            if (pb.optString("description").isNotBlank()) {
                box.addView(TextView(activity).apply {
                    text = pb.optString("description")
                    setTextColor(ObexTheme.inkDim)
                    setTextSize(TypedValue.COMPLEX_UNIT_SP, 13f)
                }, ObexTheme.lpMatch(bottom = d(10)))
            }

            if (missing.isNotEmpty()) {
                box.addView(TextView(activity).apply {
                    text = "Missing saved token(s): ${missing.joinToString(", ")}  ·  Tap to add →"
                    setTextColor(ObexTheme.warn)
                    setTextSize(TypedValue.COMPLEX_UNIT_SP, 12f)
                    typeface = ObexTheme.fontMono
                    setPadding(0, d(2), 0, d(8))
                    setOnClickListener {
                        VaultSheet.show(activity, io, showToast) {
                            (box.tag as? Dialog)?.dismiss()
                            onRefresh()
                        }
                    }
                }, ObexTheme.lpMatch())
            }

            val runBanner = TextView(activity).apply {
                setTextSize(TypedValue.COMPLEX_UNIT_SP, 12f)
                typeface = ObexTheme.fontMedium
                setPadding(d(12), d(9), d(12), d(9))
                visibility = View.GONE
            }
            box.addView(runBanner, ObexTheme.lpMatch(bottom = d(10)))

            fun setRunBanner(msg: String, color: Int, tint: Int = ObexTheme.surfaceMuted) {
                runBanner.text = msg
                runBanner.setTextColor(color)
                runBanner.background = ObexTheme.roundedBg(activity, tint, 8)
                runBanner.visibility = View.VISIBLE
            }

            val stepIds = mutableListOf<String>()
            val stepViews = linkedMapOf<String, TextView>()
            val scroll = ObexTheme.boundedScrollView(activity, 0.42f)
            val stepsCol = LinearLayout(activity).apply { orientation = LinearLayout.VERTICAL }
            pb.optJSONObject("vars")?.let { varsObj ->
                val keys = varsObj.keys().asSequence().toList().sorted()
                if (keys.isNotEmpty()) {
                    val lines = "Vars:\n" + keys.joinToString("\n") { k ->
                        "${cleanDisplay(k)} = ${cleanDisplay(varsObj.optString(k))}"
                    }
                    stepsCol.addView(TextView(activity).apply {
                        text = lines
                        setTextColor(ObexTheme.inkDim)
                        setTextSize(TypedValue.COMPLEX_UNIT_SP, 11f)
                        typeface = ObexTheme.fontMono
                        setPadding(d(10), d(8), d(10), d(8))
                        background = ObexTheme.roundedBg(activity, ObexTheme.surfaceMuted, 8)
                    }, ObexTheme.lpMatch(bottom = d(8)))
                }
            }
            val steps = pb.optJSONArray("steps") ?: JSONArray()
            for (i in 0 until steps.length()) {
                val st = steps.optJSONObject(i) ?: continue
                val sid = st.optString("id", "step-$i")
                stepIds.add(sid)
                val row = LinearLayout(activity).apply {
                    orientation = LinearLayout.VERTICAL
                    setPadding(0, d(9), 0, d(9))
                }
                row.addView(TextView(activity).apply {
                    text = "${i + 1}. ${st.optString("name", sid)}"
                    setTextColor(ObexTheme.ink)
                    setTextSize(TypedValue.COMPLEX_UNIT_SP, 14f)
                    typeface = ObexTheme.fontMedium
                })
                row.addView(TextView(activity).apply {
                    text = plainStepDescription(st)
                    setTextColor(ObexTheme.inkDim)
                    setTextSize(TypedValue.COMPLEX_UNIT_SP, 12f)
                    setPadding(0, d(3), 0, 0)
                })
                stepTechnicalSummary(st)?.let { tech ->
                    row.addView(TextView(activity).apply {
                        text = tech
                        setTextColor(ObexTheme.inkMute)
                        setTextSize(TypedValue.COMPLEX_UNIT_SP, 10.5f)
                        typeface = ObexTheme.fontMono
                        setPadding(0, d(4), 0, 0)
                    })
                }
                st.optJSONArray("checklist")?.let { cl ->
                    for (c in 0 until cl.length()) {
                        val line = cl.optString(c)
                        if (line.isNotBlank()) {
                            row.addView(TextView(activity).apply {
                                text = "• $line"
                                setTextColor(ObexTheme.inkMute)
                                setTextSize(TypedValue.COMPLEX_UNIT_SP, 12f)
                                setPadding(d(8), d(2), 0, 0)
                            })
                        }
                    }
                }
                val statusTv = TextView(activity).apply {
                    text = "Not run yet"
                    setTextColor(ObexTheme.inkMute)
                    setTextSize(TypedValue.COMPLEX_UNIT_SP, 11f)
                    typeface = ObexTheme.fontMono
                }
                stepViews[sid] = statusTv
                row.addView(statusTv, ObexTheme.lpMatch(top = d(5)))
                if (st.optString("action") == "portal.checklist") {
                    val purl = st.optString("portalUrl")
                    if (purl.startsWith("https://")) {
                        row.addView(TextView(activity).apply {
                            text = "Open website to revoke ↗"
                            setTextColor(ObexTheme.live)
                            setTextSize(TypedValue.COMPLEX_UNIT_SP, 12f)
                            typeface = ObexTheme.fontMedium
                            setPadding(0, d(5), 0, 0)
                            setOnClickListener {
                                runCatching { activity.startActivity(Intent(Intent.ACTION_VIEW, Uri.parse(purl))) }
                            }
                        })
                    }
                }
                stepsCol.addView(row)
                if (i < steps.length() - 1) stepsCol.addView(ObexTheme.divider(activity))
            }
            scroll.addView(stepsCol)
            box.addView(scroll, ObexTheme.lpMatch(bottom = d(12)))

            var primaryBtn: Button? = null
            lateinit var testBtn: Button
            var running = false
            val stepWord = if (steps.length() == 1) "step" else "steps"

            fun setBusy(busy: Boolean, dryRun: Boolean) {
                running = busy
                primaryBtn?.let { btn ->
                    if (armedOnPhone) {
                        btn.text = if (busy && !dryRun) "Running…" else "Run kill-switch now"
                        ObexTheme.styleCta(activity, btn, ObexTheme.ember, ObexTheme.ink, !busy)
                    } else {
                        btn.text = "Approve & lock on phone"
                        ObexTheme.styleCta(activity, btn, ObexTheme.ink, ObexTheme.inkDark, !busy)
                    }
                }
                testBtn.text = if (busy && dryRun) "Testing…" else "Test safely (dry run)"
                ObexTheme.styleCta(activity, testBtn, ObexTheme.surfaceMuted, ObexTheme.ink, !busy)
            }

            fun runAfterAuth(dryRun: Boolean) {
                if (running) return
                setBusy(true, dryRun)
                setRunBanner(
                    if (dryRun) "● Testing ${steps.length()} $stepWord…"
                    else "● Running ${steps.length()} $stepWord…",
                    ObexTheme.warn,
                    ObexTheme.warnTint
                )
                stepIds.forEachIndexed { idx, sid ->
                    stepViews[sid]?.let { tv ->
                        if (idx == 0) {
                            tv.text = "● Running…"
                            tv.setTextColor(ObexTheme.warn)
                        } else {
                            tv.text = "Queued…"
                            tv.setTextColor(ObexTheme.inkMute)
                        }
                    }
                }

                val refs = BreakGlassExecutor.requiredCredRefs(pbWrap)
                io.execute {
                    val creds = try {
                        VaultStore.decryptAll(activity, refs)
                    } catch (e: VaultResetException) {
                        activity.runOnUiThread {
                            if (!box.isAttachedToWindow) return@runOnUiThread
                            setBusy(false, dryRun)
                            setRunBanner("! ${e.message ?: "Vault reset"}", ObexTheme.ember, ObexTheme.emberTint)
                        }
                        return@execute
                    } catch (e: Exception) {
                        activity.runOnUiThread {
                            if (!box.isAttachedToWindow) return@runOnUiThread
                            setBusy(false, dryRun)
                            setRunBanner("! Token unlock failed: ${e.message ?: "auth required"}", ObexTheme.ember, ObexTheme.emberTint)
                        }
                        return@execute
                    }
                    var lastErrorMsg = ""
                    val updates = mutableListOf<StepProgress>()
                    val ok = BreakGlassExecutor.execute(activity, pbWrap, dryRun, creds) { upd ->
                        if (upd.status == "FAILED" && upd.message.isNotBlank()) lastErrorMsg = upd.message
                        if (upd.status != "RUNNING") updates.add(upd)
                    }
                    val seenIds = updates.map { it.stepId }.toSet()
                    activity.runOnUiThread {
                        if (!box.isAttachedToWindow) return@runOnUiThread
                        updates.forEachIndexed { idx, upd ->
                            val delayMs = (idx + 1) * 260L
                            box.postDelayed({
                                if (!box.isAttachedToWindow) return@postDelayed
                                stepViews[upd.stepId]?.let { tv ->
                                    val prefix = when (upd.status) {
                                        "OK" -> "✓ Done"
                                        "FAILED" -> "! Failed"
                                        "PORTAL" -> "→ Manual step"
                                        else -> upd.status
                                    }
                                    tv.text = "$prefix · ${upd.message}"
                                    tv.setTextColor(when (upd.status) {
                                        "OK" -> ObexTheme.live
                                        "FAILED" -> ObexTheme.ember
                                        "PORTAL" -> ObexTheme.warn
                                        else -> ObexTheme.inkDim
                                    })
                                }
                                updates.getOrNull(idx + 1)?.let { next ->
                                    stepViews[next.stepId]?.let { nextTv ->
                                        nextTv.text = "● Running…"
                                        nextTv.setTextColor(ObexTheme.warn)
                                    }
                                }
                            }, delayMs)
                        }
                        val finishDelay = (updates.size.coerceAtLeast(1) * 260L) + 120L
                        box.postDelayed({
                            if (!box.isAttachedToWindow) return@postDelayed
                            stepIds.filter { it !in seenIds }.forEach { sid ->
                                stepViews[sid]?.let { tv ->
                                    tv.text = "Skipped"
                                    tv.setTextColor(ObexTheme.inkMute)
                                }
                            }
                            setBusy(false, dryRun)
                            val bannerMsg = when {
                                dryRun && ok -> "✓ Test passed — ${steps.length()} of ${steps.length()} $stepWord verified"
                                dryRun && lastErrorMsg.isNotBlank() -> "! Test failed: $lastErrorMsg"
                                dryRun -> "! Test found issues"
                                ok -> "✓ Kill-switch completed — ${steps.length()} $stepWord finished"
                                lastErrorMsg.isNotBlank() -> "! $lastErrorMsg"
                                else -> "! Kill-switch stopped on error"
                            }
                            setRunBanner(
                                bannerMsg,
                                if (ok) ObexTheme.live else ObexTheme.ember,
                                if (ok) ObexTheme.surfaceMuted else ObexTheme.emberTint
                            )
                        }, finishDelay)
                    }
                }
            }

            fun wireRunAction(btn: Button) {
                btn.text = "Run kill-switch now"
                ObexTheme.styleCta(activity, btn, ObexTheme.ember, ObexTheme.ink, true)
                btn.setOnClickListener {
                    btn.performHapticFeedback(android.view.HapticFeedbackConstants.CLOCK_TICK)
                    BiometricGate.confirmBreakGlass(
                        activity = activity,
                        playbookName = pbName,
                        onError = { err -> setRunBanner("! $err", ObexTheme.ember, ObexTheme.emberTint) }
                    ) {
                        runAfterAuth(dryRun = false)
                    }
                }
            }

            if (!armedOnPhone) {
                val btn = ObexTheme.ctaButton(activity, "Approve & lock on phone", ObexTheme.ink, ObexTheme.inkDark) {
                    BiometricGate.confirmLockPlaybook(
                        activity = activity,
                        playbookName = pbName,
                        onError = { err -> setRunBanner("! $err", ObexTheme.ember, ObexTheme.emberTint) }
                    ) {
                        VaultStore.approvePlaybookLocally(activity, pbId, actualSha)
                        armedOnPhone = true
                        lockSubtitle.text = "${pb.optString("scenario").replace('-', ' ')}  ·  LOCKED ON PHONE"
                        lockSubtitle.setTextColor(ObexTheme.live)
                        if (tier == "phone-direct") {
                            primaryBtn?.let { wireRunAction(it) }
                        } else {
                            primaryBtn?.visibility = View.GONE
                        }
                        setRunBanner("✓ Locked on phone — syncing approval to computer…", ObexTheme.live)
                        onApproveOnNode(pbId, actualSha) { nodeOk, nodeMsg ->
                            if (!box.isAttachedToWindow) return@onApproveOnNode
                            if (nodeOk) {
                                setRunBanner("✓ Locked on phone & computer — ready to run anytime", ObexTheme.live)
                            } else {
                                setRunBanner("✓ Locked on phone · $nodeMsg", ObexTheme.warn, ObexTheme.warnTint)
                            }
                            onRefresh()
                        }
                    }
                }
                primaryBtn = btn
                box.addView(btn, ObexTheme.lpMatch(bottom = d(8)))
            } else if (tier == "phone-direct") {
                val btn = ObexTheme.ctaButton(activity, "Run kill-switch now", ObexTheme.ember, ObexTheme.ink) {}
                wireRunAction(btn)
                primaryBtn = btn
                box.addView(btn, ObexTheme.lpMatch(bottom = d(8)))
            }

            testBtn = ObexTheme.ctaButton(activity, "Test safely (dry run)", ObexTheme.surfaceMuted, ObexTheme.ink) {
                val refs = BreakGlassExecutor.requiredCredRefs(pbWrap)
                if (refs.isEmpty()) {
                    runAfterAuth(dryRun = true)
                } else {
                    BiometricGate.authenticateForVault(
                        activity = activity,
                        title = "Unlock tokens to test",
                        subtitle = pbName,
                        onError = { err -> setRunBanner("! $err", ObexTheme.ember, ObexTheme.emberTint) }
                    ) {
                        runAfterAuth(dryRun = true)
                    }
                }
            }
            box.addView(testBtn, ObexTheme.lpMatch())
        }.show()
    }

    private fun cleanDisplay(raw: String): String =
        raw.replace(Regex("[\\u061C\\u180E\\u200B-\\u200F\\u2028-\\u202E\\u2060-\\u2069\\uFEFF]"), "")
            .replace(Regex("[\\x00-\\x1f\\x7f-\\x9f]"), " ")
            .trim()

    private fun stepTechnicalSummary(st: JSONObject): String? {
        val action = st.optString("action")
        val lines = mutableListOf<String>()
        when (action) {
            "http.request", "aws.sigv4" -> {
                val method = cleanDisplay(st.optString("method", "POST"))
                val url = cleanDisplay(st.optString("url"))
                if (url.isNotEmpty()) lines.add("$method $url")
                val cred = cleanDisplay(st.optString("credentialRef"))
                val awsSvc = cleanDisplay(st.optString("awsService"))
                val awsReg = cleanDisplay(st.optString("awsRegion"))
                if (cred.isNotEmpty()) {
                    val awsInfo = if (awsSvc.isNotEmpty()) "  ·  aws:$awsSvc${if (awsReg.isNotEmpty()) "/$awsReg" else ""}" else ""
                    lines.add("token: $cred$awsInfo")
                }
                st.optJSONObject("headers")?.let { hdrs ->
                    val hKeys = hdrs.keys().asSequence().toList().sorted()
                    if (hKeys.isNotEmpty()) {
                        lines.add("headers: " + hKeys.joinToString(", ") { k -> "${cleanDisplay(k)}=${cleanDisplay(hdrs.optString(k))}" })
                    }
                }
                val body = cleanDisplay(st.optString("body"))
                if (body.isNotEmpty()) {
                    lines.add("body: $body")
                }
                val dryUrl = cleanDisplay(st.optString("dryRunUrl"))
                if (dryUrl.isNotEmpty()) {
                    val dryMethod = cleanDisplay(st.optString("dryRunMethod").ifBlank { "GET" })
                    lines.add("dryRun: $dryMethod $dryUrl")
                }
            }
            "host.command" -> {
                st.optJSONArray("command")?.let { arr ->
                    val args = (0 until arr.length()).map { idx ->
                        val escaped = cleanDisplay(arr.optString(idx)).replace("\\", "\\\\").replace("\"", "\\\"")
                        "\"$escaped\""
                    }
                    if (args.isNotEmpty()) lines.add("cmd: ${args.joinToString(" ")}")
                }
            }
            "portal.checklist" -> {
                val purl = cleanDisplay(st.optString("portalUrl"))
                if (purl.isNotEmpty()) lines.add(purl)
            }
        }
        return lines.takeIf { it.isNotEmpty() }?.joinToString("\n")
    }

    private fun plainStepDescription(st: JSONObject): String {
        val action = st.optString("action")
        val prov = st.optString("provider").replaceFirstChar { it.uppercase() }
        return when (action) {
            "generate.secret" -> {
                val gen = st.optJSONObject("generate")
                val kind = gen?.optString("kind").orEmpty()
                val bytes = gen?.optInt("bytes", 32) ?: 32
                if (kind == "version-tag") {
                    "Creates a fresh version tag on this phone to track the replacement key."
                } else {
                    "Creates a brand-new random ${bytes * 8}-bit key directly on this phone."
                }
            }
            "portal.checklist" -> "Opens $prov in your browser so you can revoke access manually."
            else -> {
                val method = st.optString("method", "POST")
                val url = st.optString("url")
                val host = runCatching { Uri.parse(url).host.orEmpty() }.getOrDefault("")
                if (host.isNotBlank()) "Sends HTTPS $method to $host directly from this phone."
                else "Sends an authenticated HTTPS request to $prov from this phone."
            }
        }
    }
}
