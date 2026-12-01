package dev.obex.mobile

import android.app.Activity
import android.app.Dialog
import android.content.Intent
import android.net.Uri
import android.text.InputType
import android.util.TypedValue
import android.view.Gravity
import android.view.View
import android.widget.EditText
import android.widget.LinearLayout
import android.widget.ScrollView
import android.widget.TextView
import java.util.concurrent.ExecutorService

object VaultSheet {
    fun show(
        activity: Activity,
        io: ExecutorService,
        showToast: (String) -> Unit,
        onChanged: () -> Unit = {}
    ) {
        val d = { v: Int -> ObexTheme.dp(activity, v) }
        lateinit var listBox: LinearLayout
        lateinit var statusLine: TextView

        fun renderList() {
            listBox.removeAllViews()
            val creds = VaultStore.listCredentials(activity)
            val providers = VaultStore.loadProviders(activity).associateBy { it.id }
            if (creds.isEmpty()) {
                listBox.addView(TextView(activity).apply {
                    text = "No break-glass tokens stored on this phone yet.\nAdd dedicated scoped tokens here so you can contain incidents directly over cellular."
                    setTextColor(ObexTheme.inkDim)
                    setTextSize(TypedValue.COMPLEX_UNIT_SP, 13f)
                    setPadding(0, d(8), 0, d(14))
                })
                return
            }
            creds.forEachIndexed { idx, cred ->
                if (idx > 0) listBox.addView(ObexTheme.divider(activity))
                val row = LinearLayout(activity).apply {
                    orientation = LinearLayout.VERTICAL
                    setPadding(0, d(10), 0, d(10))
                }
                val top = LinearLayout(activity).apply {
                    orientation = LinearLayout.HORIZONTAL
                    gravity = Gravity.CENTER_VERTICAL
                }
                top.addView(TextView(activity).apply {
                    text = cred.label.ifBlank { cred.id }
                    setTextColor(ObexTheme.ink)
                    setTextSize(TypedValue.COMPLEX_UNIT_SP, 15f)
                    typeface = ObexTheme.fontMedium
                }, LinearLayout.LayoutParams(0, LinearLayout.LayoutParams.WRAP_CONTENT, 1f))
                top.addView(TextView(activity).apply {
                    text = cred.provider.uppercase()
                    setTextColor(ObexTheme.live)
                    setTextSize(TypedValue.COMPLEX_UNIT_SP, 11f)
                    typeface = ObexTheme.fontMono
                    setPadding(d(8), d(3), d(8), d(3))
                    background = ObexTheme.roundedBg(activity, ObexTheme.surfaceMuted, 8)
                })
                row.addView(top, ObexTheme.lpMatch())

                row.addView(TextView(activity).apply {
                    text = "ref: ${cred.id}  ·  hosts: ${cred.allowedHosts.joinToString(", ")}"
                    setTextColor(ObexTheme.inkMute)
                    setTextSize(TypedValue.COMPLEX_UNIT_SP, 11f)
                    typeface = ObexTheme.fontMono
                }, ObexTheme.lpMatch(top = d(3), bottom = d(8)))

                val btns = LinearLayout(activity).apply { orientation = LinearLayout.HORIZONTAL }
                val testBtn = TextView(activity).apply {
                    text = "Test token"
                    setTextColor(ObexTheme.ink)
                    setTextSize(TypedValue.COMPLEX_UNIT_SP, 12f)
                    typeface = ObexTheme.fontMedium
                    setPadding(d(12), d(6), d(12), d(6))
                    background = ObexTheme.roundedBg(activity, ObexTheme.surfaceMuted, 8)
                    setOnClickListener {
                        val prov = providers[cred.provider]
                        if (prov == null) {
                            showToast("Unknown provider ${cred.provider}")
                            return@setOnClickListener
                        }
                        BiometricGate.authenticateForVault(activity, "Unlock token vault", "Verify ${cred.id}") {
                            statusLine.text = "Testing ${cred.id} directly over HTTPS…"
                            statusLine.setTextColor(ObexTheme.warn)
                            io.execute {
                                val (ok, msg) = try {
                                    val dec = VaultStore.decryptCredential(activity, cred.id)
                                    if (dec == null) false to "Credential not found in vault"
                                    else BreakGlassExecutor.testCredential(dec.first, dec.second, prov)
                                } catch (e: VaultResetException) {
                                    activity.runOnUiThread { renderList(); onChanged() }
                                    false to (e.message ?: "Vault reset")
                                } catch (e: Exception) {
                                    false to (e.message ?: "Vault unlock failed")
                                }
                                activity.runOnUiThread {
                                    statusLine.text = "${cred.id}: $msg"
                                    statusLine.setTextColor(if (ok) ObexTheme.live else ObexTheme.ember)
                                }
                            }
                        }
                    }
                }
                val delBtn = TextView(activity).apply {
                    text = "Delete"
                    setTextColor(ObexTheme.ember)
                    setTextSize(TypedValue.COMPLEX_UNIT_SP, 12f)
                    typeface = ObexTheme.fontMedium
                    setPadding(d(12), d(6), d(12), d(6))
                    setOnClickListener {
                        VaultStore.deleteCredential(activity, cred.id)
                        renderList()
                        onChanged()
                        showToast("Deleted ${cred.id}")
                    }
                }
                btns.addView(testBtn, LinearLayout.LayoutParams(LinearLayout.LayoutParams.WRAP_CONTENT, LinearLayout.LayoutParams.WRAP_CONTENT).apply { rightMargin = d(10) })
                btns.addView(delBtn)
                row.addView(btns)
                listBox.addView(row)
            }
        }

        ObexSheet.createSheet(activity) { box ->
            box.setPadding(d(22), d(16), d(22), d(22))
            box.addView(TextView(activity).apply {
                text = "Phone Token Vault"
                setTextColor(ObexTheme.ink)
                setTextSize(TypedValue.COMPLEX_UNIT_SP, 18f)
                typeface = ObexTheme.fontMedium
            }, ObexTheme.lpMatch())

            box.addView(TextView(activity).apply {
                text = "Keystore: ${VaultStore.protectionLabel(activity)}  ·  Host-bound HTTPS"
                setTextColor(ObexTheme.live)
                setTextSize(TypedValue.COMPLEX_UNIT_SP, 11f)
                typeface = ObexTheme.fontMono
            }, ObexTheme.lpMatch(top = d(3), bottom = d(10)))

            statusLine = TextView(activity).apply {
                text = ""
                setTextColor(ObexTheme.inkMute)
                setTextSize(TypedValue.COMPLEX_UNIT_SP, 12f)
                typeface = ObexTheme.fontMono
            }
            box.addView(statusLine, ObexTheme.lpMatch(bottom = d(6)))

            val scroll = ScrollView(activity).apply { isFillViewport = false }
            listBox = LinearLayout(activity).apply { orientation = LinearLayout.VERTICAL }
            scroll.addView(listBox)
            box.addView(scroll, LinearLayout.LayoutParams(LinearLayout.LayoutParams.MATCH_PARENT, 0, 1f).apply {
                bottomMargin = d(12)
            })

            box.addView(ObexTheme.ctaButton(activity, "Add break-glass token", ObexTheme.ink, ObexTheme.inkDark) {
                showProviderPicker(activity) { prov ->
                    showAddTokenSheet(activity, prov) {
                        renderList()
                        onChanged()
                        showToast("Saved ${prov.name} token in Keystore")
                    }
                }
            }, ObexTheme.lpMatch())

            renderList()
        }.show()
    }

    private fun showProviderPicker(activity: Activity, onPick: (ProviderCatalogItem) -> Unit) {
        val d = { v: Int -> ObexTheme.dp(activity, v) }
        val providers = VaultStore.loadProviders(activity).filter { it.authMode != "portal-only" }
        ObexSheet.createSheet(activity) { box ->
            box.setPadding(d(22), d(16), d(22), d(20))
            box.addView(TextView(activity).apply {
                text = "Choose provider (${providers.size})"
                setTextColor(ObexTheme.ink)
                setTextSize(TypedValue.COMPLEX_UNIT_SP, 17f)
                typeface = ObexTheme.fontMedium
            }, ObexTheme.lpMatch(bottom = d(10)))

            val scroll = ScrollView(activity)
            val col = LinearLayout(activity).apply { orientation = LinearLayout.VERTICAL }
            providers.forEachIndexed { idx, p ->
                if (idx > 0) col.addView(ObexTheme.divider(activity))
                val row = LinearLayout(activity).apply {
                    orientation = LinearLayout.VERTICAL
                    setPadding(0, d(10), 0, d(10))
                    setOnClickListener {
                        (box.tag as? Dialog)?.dismiss()
                        onPick(p)
                    }
                }
                row.addView(TextView(activity).apply {
                    text = "${p.name}  ·  ${p.category}"
                    setTextColor(ObexTheme.ink)
                    setTextSize(TypedValue.COMPLEX_UNIT_SP, 15f)
                    typeface = ObexTheme.fontMedium
                })
                row.addView(TextView(activity).apply {
                    text = p.allowedHosts.ifEmpty { listOf("custom https host") }.joinToString(", ")
                    setTextColor(ObexTheme.inkMute)
                    setTextSize(TypedValue.COMPLEX_UNIT_SP, 11f)
                    typeface = ObexTheme.fontMono
                })
                col.addView(row)
            }
            scroll.addView(col)
            box.addView(scroll, LinearLayout.LayoutParams(LinearLayout.LayoutParams.MATCH_PARENT, d(420)))
        }.show()
    }

    private fun showAddTokenSheet(activity: Activity, prov: ProviderCatalogItem, onSaved: () -> Unit) {
        val d = { v: Int -> ObexTheme.dp(activity, v) }
        ObexSheet.createSheet(activity) { box ->
            box.setPadding(d(22), d(16), d(22), d(22))
            box.addView(TextView(activity).apply {
                text = "Add ${prov.name} token"
                setTextColor(ObexTheme.ink)
                setTextSize(TypedValue.COMPLEX_UNIT_SP, 17f)
                typeface = ObexTheme.fontMedium
            }, ObexTheme.lpMatch(bottom = d(4)))

            box.addView(TextView(activity).apply {
                text = "Scopes: ${prov.leastPrivilegeScopes.ifBlank { "Break-glass minimal scope" }}"
                setTextColor(ObexTheme.inkDim)
                setTextSize(TypedValue.COMPLEX_UNIT_SP, 12f)
            }, ObexTheme.lpMatch(bottom = d(6)))

            if (prov.tokenSetupUrl.startsWith("https://")) {
                box.addView(TextView(activity).apply {
                    text = "Open token setup page ↗"
                    setTextColor(ObexTheme.live)
                    setTextSize(TypedValue.COMPLEX_UNIT_SP, 12f)
                    typeface = ObexTheme.fontMedium
                    setPadding(0, d(4), 0, d(10))
                    setOnClickListener {
                        runCatching { activity.startActivity(Intent(Intent.ACTION_VIEW, Uri.parse(prov.tokenSetupUrl))) }
                    }
                })
            }

            val refInput = makeInput(activity, "Credential ref ID", "${prov.id}-breakglass", secret = false)
            box.addView(refInput, ObexTheme.lpMatch(bottom = d(10)))

            val isAws = prov.authMode == "aws-sigv4"
            val tokenInput = makeInput(activity, if (isAws) "AWS Access Key ID (AKIA…)" else if (prov.authMode == "basic") "email:api_key or sid:token" else "API Token", "", secret = !isAws)
            box.addView(tokenInput, ObexTheme.lpMatch(bottom = d(10)))

            val secretKeyInput = if (isAws) {
                makeInput(activity, "AWS Secret Access Key", "", secret = true).also {
                    box.addView(it, ObexTheme.lpMatch(bottom = d(10)))
                }
            } else null

            val customHostInput = if (prov.allowCustomHost) {
                makeInput(activity, "Custom HTTPS host (optional, e.g. vault.example.com)", "", secret = false).also {
                    box.addView(it, ObexTheme.lpMatch(bottom = d(10)))
                }
            } else null

            val errView = TextView(activity).apply {
                setTextColor(ObexTheme.ember)
                setTextSize(TypedValue.COMPLEX_UNIT_SP, 12f)
            }
            box.addView(errView, ObexTheme.lpMatch(bottom = d(8)))

            box.addView(ObexTheme.ctaButton(activity, "Encrypt & save in Keystore", ObexTheme.ember, ObexTheme.ink) {
                val ref = refInput.text.toString().trim()
                val tok = tokenInput.text.toString().trim()
                val sec = secretKeyInput?.text?.toString()?.trim().orEmpty()
                if (ref.isBlank() || tok.isBlank() || (isAws && sec.isBlank())) {
                    errView.text = "Fill all required credential fields"
                    return@ctaButton
                }
                val customHost = customHostInput?.text?.toString()?.trim().orEmpty()
                val hosts = if (customHost.isNotBlank()) listOf(customHost) else prov.allowedHosts
                if (hosts.isEmpty()) {
                    errView.text = "Enter an allowed HTTPS host"
                    return@ctaButton
                }
                BiometricGate.authenticateForVault(activity, "Unlock token vault", "Save ${prov.name} ($ref)") {
                    try {
                        VaultStore.saveCredential(
                            activity,
                            VaultCredMeta(
                                id = ref,
                                provider = prov.id,
                                label = "${prov.name} ($ref)",
                                authMode = prov.authMode,
                                authHeader = prov.authHeader,
                                authPrefix = prov.authPrefix,
                                allowedHosts = hosts,
                                createdAt = System.currentTimeMillis()
                            ),
                            VaultSecret(token = tok, secretKey = sec)
                        )
                        (box.tag as? Dialog)?.dismiss()
                        onSaved()
                    } catch (e: Exception) {
                        errView.text = e.message ?: "Keystore encryption failed"
                    }
                }
            }, ObexTheme.lpMatch())
        }.show()
    }

    private fun makeInput(activity: Activity, hintText: String, initial: String, secret: Boolean): EditText {
        val d = { v: Int -> ObexTheme.dp(activity, v) }
        return EditText(activity).apply {
            hint = hintText
            setText(initial)
            setHintTextColor(ObexTheme.inkMute)
            setTextColor(ObexTheme.ink)
            setTextSize(TypedValue.COMPLEX_UNIT_SP, 14f)
            typeface = ObexTheme.fontMono
            setPadding(d(12), d(11), d(12), d(11))
            background = ObexTheme.roundedBg(activity, ObexTheme.surfaceMuted, 10)
            isSingleLine = true
            if (secret) {
                inputType = InputType.TYPE_CLASS_TEXT or InputType.TYPE_TEXT_VARIATION_PASSWORD
            }
        }
    }
}
