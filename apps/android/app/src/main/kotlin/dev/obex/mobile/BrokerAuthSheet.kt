package dev.obex.mobile

import android.app.Activity
import android.app.Dialog
import android.content.ClipboardManager
import android.content.Intent
import android.net.Uri
import android.text.Editable
import android.text.InputType
import android.text.TextWatcher
import android.util.TypedValue
import android.view.Gravity
import android.widget.Button
import android.widget.EditText
import android.widget.LinearLayout
import android.widget.TextView
import org.json.JSONObject

object BrokerAuthSheet {
    fun show(
        activity: Activity,
        prompt: JSONObject,
        onSubmitToken: (connector: String, token: String) -> Unit,
        onSkip: (connector: String) -> Unit,
        onCancelJob: () -> Unit
    ): Dialog {
        val connector = prompt.optString("connector")
        val display = prompt.optString("displayName", connector)
        val mode = prompt.optString("mode", "token")
        val url = prompt.optString("url")
        val hintNote = prompt.optString("instructions")
        val step = prompt.optInt("stepIndex", 1)
        val total = prompt.optInt("totalSteps", 1)

        val dlg = ObexSheet.createSheet(activity) { box ->
            val d = { v: Int -> ObexTheme.dp(activity, v) }
            box.setPadding(d(24), d(18), d(24), d(24))

            val stepTag = if (total > 1) " · $step/$total" else ""
            box.addView(TextView(activity).apply {
                text = if (mode == "token") "$display token$stepTag" else "$display sign in$stepTag"
                setTextColor(ObexTheme.ink)
                setTextSize(TypedValue.COMPLEX_UNIT_SP, 19f)
                typeface = ObexTheme.fontMedium
            })
            if (hintNote.isNotBlank()) {
                box.addView(TextView(activity).apply {
                    text = hintNote
                    setTextColor(ObexTheme.inkMute)
                    setTextSize(TypedValue.COMPLEX_UNIT_SP, 13f)
                    setPadding(0, d(4), 0, d(18))
                })
            }

            if (url.isNotBlank()) {
                val step1 = LinearLayout(activity).apply {
                    orientation = LinearLayout.HORIZONTAL
                    gravity = Gravity.CENTER_VERTICAL
                    setPadding(0, 0, 0, d(14))
                }
                step1.addView(TextView(activity).apply {
                    text = if (mode == "token") "1. Copy token" else "1. Sign in on host"
                    setTextColor(ObexTheme.inkDim)
                    setTextSize(TypedValue.COMPLEX_UNIT_SP, 14f)
                }, LinearLayout.LayoutParams(0, LinearLayout.LayoutParams.WRAP_CONTENT, 1f))
                step1.addView(TextView(activity).apply {
                    text = "Open $display ↗"
                    setTextColor(ObexTheme.ink)
                    setTextSize(TypedValue.COMPLEX_UNIT_SP, 14f)
                    typeface = ObexTheme.fontMedium
                    setPadding(d(12), d(8), 0, d(8))
                    setOnClickListener {
                        runCatching { activity.startActivity(Intent(Intent.ACTION_VIEW, Uri.parse(url))) }
                    }
                })
                box.addView(step1, ObexTheme.lpMatch())
            }

            var tokenInput: EditText? = null
            lateinit var continueBtn: Button

            if (mode == "token") {
                box.addView(TextView(activity).apply {
                    text = "2. Paste here"
                    setTextColor(ObexTheme.inkDim)
                    setTextSize(TypedValue.COMPLEX_UNIT_SP, 14f)
                    setPadding(0, 0, 0, d(4))
                }, ObexTheme.lpMatch())

                val inputRow = LinearLayout(activity).apply {
                    orientation = LinearLayout.HORIZONTAL
                    gravity = Gravity.CENTER_VERTICAL
                    background = ObexTheme.underlineBg(activity, ObexTheme.hairline, 1)
                }
                tokenInput = EditText(activity).apply {
                    hint = "API token"
                    setHintTextColor(ObexTheme.inkMute)
                    setTextColor(ObexTheme.ink)
                    setTextSize(TypedValue.COMPLEX_UNIT_SP, 14f)
                    typeface = ObexTheme.fontMono
                    inputType = InputType.TYPE_CLASS_TEXT or InputType.TYPE_TEXT_VARIATION_PASSWORD
                    background = null
                    setPadding(0, d(12), d(8), d(12))
                    isSingleLine = true
                }
                val pasteBtn = TextView(activity).apply {
                    text = "Paste"
                    setTextColor(ObexTheme.inkDim)
                    setTextSize(TypedValue.COMPLEX_UNIT_SP, 14f)
                    typeface = ObexTheme.fontMedium
                    minimumHeight = d(44)
                    gravity = Gravity.CENTER
                    setPadding(d(12), 0, d(4), 0)
                    setOnClickListener {
                        val cm = activity.getSystemService(ClipboardManager::class.java)
                        val clip = cm?.primaryClip?.getItemAt(0)?.coerceToText(activity)?.toString().orEmpty()
                        if (clip.isNotBlank()) tokenInput.setText(clip.trim())
                    }
                }
                inputRow.addView(tokenInput, LinearLayout.LayoutParams(0, LinearLayout.LayoutParams.WRAP_CONTENT, 1f))
                inputRow.addView(pasteBtn)
                box.addView(inputRow, ObexTheme.lpMatch(bottom = d(18)))
            }

            continueBtn = ObexTheme.ctaButton(activity, "Continue", ObexTheme.ember, ObexTheme.ink) {
                val tok = tokenInput?.text?.toString()?.trim().orEmpty()
                if (mode == "token" && tok.isBlank()) return@ctaButton
                (box.tag as? Dialog)?.dismiss()
                onSubmitToken(connector, tok)
            }
            if (mode == "token") {
                ObexTheme.styleCta(activity, continueBtn, ObexTheme.ember, ObexTheme.ink, false)
                tokenInput?.addTextChangedListener(object : TextWatcher {
                    override fun beforeTextChanged(s: CharSequence?, start: Int, count: Int, after: Int) {}
                    override fun onTextChanged(s: CharSequence?, start: Int, before: Int, count: Int) {}
                    override fun afterTextChanged(s: Editable?) {
                        ObexTheme.styleCta(activity, continueBtn, ObexTheme.ember, ObexTheme.ink, !s.isNullOrBlank())
                    }
                })
            }
            box.addView(continueBtn, ObexTheme.lpMatch(bottom = d(10)))

            val footer = LinearLayout(activity).apply {
                orientation = LinearLayout.HORIZONTAL
                gravity = Gravity.CENTER
            }
            footer.addView(TextView(activity).apply {
                text = "Skip"
                setTextColor(ObexTheme.inkDim)
                setTextSize(TypedValue.COMPLEX_UNIT_SP, 14f)
                typeface = ObexTheme.fontMedium
                gravity = Gravity.CENTER
                minimumHeight = d(44)
                setOnClickListener {
                    (box.tag as? Dialog)?.dismiss()
                    onSkip(connector)
                }
            }, LinearLayout.LayoutParams(0, LinearLayout.LayoutParams.WRAP_CONTENT, 1f))
            footer.addView(TextView(activity).apply {
                text = "Cancel"
                setTextColor(ObexTheme.inkMute)
                setTextSize(TypedValue.COMPLEX_UNIT_SP, 14f)
                typeface = ObexTheme.fontMedium
                gravity = Gravity.CENTER
                minimumHeight = d(44)
                setOnClickListener {
                    (box.tag as? Dialog)?.dismiss()
                    onCancelJob()
                }
            }, LinearLayout.LayoutParams(0, LinearLayout.LayoutParams.WRAP_CONTENT, 1f))
            box.addView(footer, ObexTheme.lpMatch())
        }
        dlg.setCancelable(false)
        dlg.show()
        return dlg
    }
}
