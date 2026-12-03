package dev.obex.mobile

import android.app.Activity
import android.app.Dialog
import android.content.Intent
import android.net.Uri
import android.util.TypedValue
import android.view.Gravity
import android.view.View
import android.widget.LinearLayout
import android.widget.ScrollView
import android.widget.TextView
import org.json.JSONArray
import org.json.JSONObject
import java.util.concurrent.ExecutorService

object BreakGlassSheet {
    fun show(
        activity: Activity,
        io: ExecutorService,
        onApproveOnNode: (String, String, (Boolean, String) -> Unit) -> Unit,
        onSyncFromNode: ((Boolean) -> Unit) -> Unit,
        showToast: (String) -> Unit
    ) {
        val d = { v: Int -> ObexTheme.dp(activity, v) }
        lateinit var listBox: LinearLayout
        lateinit var vaultBtn: android.widget.Button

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
                    showPlaybookDetail(activity, io, pbWrap, creds, onApproveOnNode, showToast) {
                        onSyncFromNode { renderPlaybooks() }
                    }
                })
            }
        }

        ObexSheet.createSheet(activity) { box ->
            box.setPadding(d(22), d(16), d(22), d(22))
            box.addView(TextView(activity).apply {
                text = "Emergency kill-switch"
                setTextColor(ObexTheme.ink)
                setTextSize(TypedValue.COMPLEX_UNIT_SP, 19f)
                typeface = ObexTheme.fontMedium
            }, ObexTheme.lpMatch(bottom = d(4)))

            box.addView(TextView(activity).apply {
                text = "Revoke cloud accounts & servers straight from this phone — even if your computer is stolen or offline."
                setTextColor(ObexTheme.inkDim)
                setTextSize(TypedValue.COMPLEX_UNIT_SP, 13f)
            }, ObexTheme.lpMatch(bottom = d(4)))

            box.addView(TextView(activity).apply {
                text = "Separate from Protection level, which checks and upgrades keys on your computer."
                setTextColor(ObexTheme.inkMute)
                setTextSize(TypedValue.COMPLEX_UNIT_SP, 12f)
            }, ObexTheme.lpMatch(bottom = d(12)))

            val scroll = ScrollView(activity).apply { isVerticalScrollBarEnabled = false }
            listBox = LinearLayout(activity).apply { orientation = LinearLayout.VERTICAL }
            scroll.addView(listBox)
            box.addView(scroll, LinearLayout.LayoutParams(LinearLayout.LayoutParams.MATCH_PARENT, LinearLayout.LayoutParams.WRAP_CONTENT).apply {
                bottomMargin = d(14)
            })

            box.addView(ObexTheme.ctaButton(activity, "Sync from computer", ObexTheme.ink, ObexTheme.inkDark) {
                onSyncFromNode { ok ->
                    renderPlaybooks()
                    val count = VaultStore.loadCachedPlaybooks(activity).size
                    showToast(when {
                        ok && count > 0 -> "Synced $count kill-${if (count == 1) "switch" else "switches"}"
                        ok -> "Connected — no kill-switches created on computer yet"
                        else -> "Offline — showing saved kill-switches"
                    })
                }
            }, ObexTheme.lpMatch(bottom = d(8)))

            vaultBtn = ObexTheme.ctaButton(activity, "Saved cloud tokens (0)", ObexTheme.surfaceMuted, ObexTheme.ink) {
                VaultSheet.show(activity, io, showToast) { renderPlaybooks() }
            }
            box.addView(vaultBtn, ObexTheme.lpMatch())

            renderPlaybooks()
            if (VaultStore.loadCachedPlaybooks(activity).isEmpty()) {
                onSyncFromNode { ok -> if (ok) renderPlaybooks() }
            }
        }.show()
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

    private fun showPlaybookDetail(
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
            showToast("Invalid playbook payload (missing canonicalJson)")
            return
        }
        val pbId = pb.optString("id")
        val pbName = pb.optString("name", pbId)
        val actualSha = BreakGlassExecutor.canonicalSha256(pbWrap)
        val armedOnPhone = BreakGlassExecutor.isPlaybookArmed(activity, pbWrap)
        val missing = BreakGlassExecutor.requiredCredRefs(pbWrap).filter { it !in credIds }

        ObexSheet.createSheet(activity) { box ->
            box.setPadding(d(22), d(16), d(22), d(22))
            box.addView(TextView(activity).apply {
                text = pbName
                setTextColor(ObexTheme.ink)
                setTextSize(TypedValue.COMPLEX_UNIT_SP, 17f)
                typeface = ObexTheme.fontMedium
            }, ObexTheme.lpMatch())

            box.addView(TextView(activity).apply {
                text = "${pb.optString("scenario")}  ·  sha256:${actualSha.take(12)}  ·  ${if (armedOnPhone) "LOCKED ON PHONE" else "NOT LOCKED YET"}"
                setTextColor(if (armedOnPhone) ObexTheme.live else ObexTheme.warn)
                setTextSize(TypedValue.COMPLEX_UNIT_SP, 11f)
                typeface = ObexTheme.fontMono
            }, ObexTheme.lpMatch(top = d(3), bottom = d(8)))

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

            val stepViews = linkedMapOf<String, TextView>()
            val scroll = ScrollView(activity)
            val stepsCol = LinearLayout(activity).apply { orientation = LinearLayout.VERTICAL }
            pb.optJSONObject("vars")?.takeIf { it.length() > 0 }?.let { vo ->
                val varLines = mutableListOf<String>()
                val keys = vo.keys()
                while (keys.hasNext()) {
                    val k = keys.next()
                    varLines.add("$k = ${vo.optString(k)}")
                }
                stepsCol.addView(TextView(activity).apply {
                    text = "Vars:\n" + varLines.sorted().joinToString("\n")
                    setTextColor(ObexTheme.inkDim)
                    setTextSize(TypedValue.COMPLEX_UNIT_SP, 11f)
                    typeface = ObexTheme.fontMono
                    setPadding(d(10), d(8), d(10), d(8))
                    background = ObexTheme.roundedBg(activity, ObexTheme.surfaceMuted, 8)
                }, ObexTheme.lpMatch(bottom = d(8)))
            }
            val steps = pb.optJSONArray("steps") ?: JSONArray()
            for (i in 0 until steps.length()) {
                val st = steps.optJSONObject(i) ?: continue
                val sid = st.optString("id", "step-$i")
                val row = LinearLayout(activity).apply {
                    orientation = LinearLayout.VERTICAL
                    setPadding(0, d(8), 0, d(8))
                }
                row.addView(TextView(activity).apply {
                    text = "${i + 1}. ${st.optString("name", sid)}  (${st.optString("provider")})"
                    setTextColor(ObexTheme.ink)
                    setTextSize(TypedValue.COMPLEX_UNIT_SP, 14f)
                    typeface = ObexTheme.fontMedium
                })
                val targetLine = when (st.optString("action")) {
                    "portal.checklist" -> st.optString("portalUrl")
                    "generate.secret" -> "CSPRNG ${st.optJSONObject("generate")?.optInt("bytes", 32) ?: 32} bytes on device"
                    else -> "${st.optString("method")} ${st.optString("url")}"
                }
                row.addView(TextView(activity).apply {
                    text = targetLine
                    setTextColor(ObexTheme.inkMute)
                    setTextSize(TypedValue.COMPLEX_UNIT_SP, 11f)
                    typeface = ObexTheme.fontMono
                })
                st.optString("body").takeIf { it.isNotBlank() }?.let { b ->
                    row.addView(TextView(activity).apply {
                        text = "body: $b"
                        setTextColor(ObexTheme.inkDim)
                        setTextSize(TypedValue.COMPLEX_UNIT_SP, 10f)
                        typeface = ObexTheme.fontMono
                    }, ObexTheme.lpMatch(top = d(2)))
                }
                st.optJSONObject("headers")?.takeIf { it.length() > 0 }?.let { ho ->
                    val hParts = mutableListOf<String>()
                    val hk = ho.keys()
                    while (hk.hasNext()) {
                        val k = hk.next()
                        hParts.add("$k: ${ho.optString(k)}")
                    }
                    row.addView(TextView(activity).apply {
                        text = "headers: ${hParts.sorted().joinToString(", ")}"
                        setTextColor(ObexTheme.inkDim)
                        setTextSize(TypedValue.COMPLEX_UNIT_SP, 10f)
                        typeface = ObexTheme.fontMono
                    }, ObexTheme.lpMatch(top = d(2)))
                }
                st.optString("dryRunUrl").takeIf { it.isNotBlank() }?.let { du ->
                    val dm = st.optString("dryRunMethod", "GET").ifBlank { "GET" }
                    row.addView(TextView(activity).apply {
                        text = "dry-run: $dm $du"
                        setTextColor(ObexTheme.inkMute)
                        setTextSize(TypedValue.COMPLEX_UNIT_SP, 10f)
                        typeface = ObexTheme.fontMono
                    }, ObexTheme.lpMatch(top = d(2)))
                }
                val statusTv = TextView(activity).apply {
                    text = "Ready"
                    setTextColor(ObexTheme.inkDim)
                    setTextSize(TypedValue.COMPLEX_UNIT_SP, 11f)
                    typeface = ObexTheme.fontMono
                }
                stepViews[sid] = statusTv
                row.addView(statusTv, ObexTheme.lpMatch(top = d(2)))
                if (st.optString("action") == "portal.checklist") {
                    val purl = st.optString("portalUrl")
                    if (purl.startsWith("https://")) {
                        row.addView(TextView(activity).apply {
                            text = "Open vendor portal ↗"
                            setTextColor(ObexTheme.live)
                            setTextSize(TypedValue.COMPLEX_UNIT_SP, 12f)
                            setPadding(0, d(4), 0, 0)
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
            box.addView(scroll, LinearLayout.LayoutParams(LinearLayout.LayoutParams.MATCH_PARENT, 0, 1f).apply {
                bottomMargin = d(12)
            })

            fun runAfterAuth(dryRun: Boolean) {
                val refs = BreakGlassExecutor.requiredCredRefs(pbWrap)
                io.execute {
                    val creds = try {
                        VaultStore.decryptAll(activity, refs)
                    } catch (e: VaultResetException) {
                        activity.runOnUiThread { showToast(e.message ?: "Vault reset") }
                        return@execute
                    } catch (e: Exception) {
                        activity.runOnUiThread { showToast("Vault unlock failed: ${e.message ?: "auth required"}") }
                        return@execute
                    }
                    var lastErrorMsg = ""
                    val ok = BreakGlassExecutor.execute(activity, pbWrap, dryRun, creds) { upd ->
                        if (upd.status == "FAILED" && upd.message.isNotBlank()) {
                            lastErrorMsg = upd.message
                        }
                        activity.runOnUiThread {
                            stepViews[upd.stepId]?.let { tv ->
                                tv.text = "${upd.status} · ${upd.message}"
                                tv.setTextColor(when (upd.status) {
                                    "OK" -> ObexTheme.live
                                    "FAILED" -> ObexTheme.ember
                                    "PORTAL", "RUNNING" -> ObexTheme.warn
                                    else -> ObexTheme.inkDim
                                })
                            }
                        }
                    }
                    activity.runOnUiThread {
                        showToast(when {
                            dryRun && ok -> "Test passed"
                            dryRun && lastErrorMsg.isNotBlank() -> "Test failed: $lastErrorMsg"
                            dryRun -> "Test found issues"
                            ok -> "Kill-switch completed"
                            lastErrorMsg.isNotBlank() -> lastErrorMsg
                            else -> "Kill-switch stopped on error"
                        })
                    }
                }
            }

            if (!armedOnPhone) {
                box.addView(ObexTheme.ctaButton(activity, "Approve & lock on phone", ObexTheme.ink, ObexTheme.inkDark) {
                    BiometricGate.confirmLockPlaybook(activity, pbName) {
                        VaultStore.approvePlaybookLocally(activity, pbId, actualSha)
                        onApproveOnNode(pbId, actualSha) { nodeOk, nodeMsg ->
                            showToast(if (nodeOk) "Locked on phone & computer" else "Locked on phone · $nodeMsg")
                        }
                        (box.tag as? Dialog)?.dismiss()
                        onRefresh()
                    }
                }, ObexTheme.lpMatch(bottom = d(8)))
            } else if (pb.optString("tier") == "phone-direct") {
                box.addView(ObexTheme.ctaButton(activity, "Run kill-switch now", ObexTheme.ember, ObexTheme.ink) {
                    BiometricGate.confirmBreakGlass(activity, pbName) { runAfterAuth(dryRun = false) }
                }, ObexTheme.lpMatch(bottom = d(8)))
            }

            box.addView(ObexTheme.ctaButton(activity, "Test safely (dry run)", ObexTheme.surfaceMuted, ObexTheme.ink) {
                BiometricGate.authenticateForVault(activity, "Unlock vault for preflight", pbName) {
                    runAfterAuth(dryRun = true)
                }
            }, ObexTheme.lpMatch())
        }.show()
    }
}
