package dev.obex.mobile

import android.app.Activity
import android.content.ClipboardManager
import android.text.Editable
import android.text.TextWatcher
import android.util.TypedValue
import android.view.Gravity
import android.view.View
import android.widget.Button
import android.widget.EditText
import android.widget.LinearLayout
import android.widget.TextView

class PairScreen(
    private val activity: Activity,
    private val onPair: (String) -> Unit,
    private val onCancel: () -> Unit,
    private val onOpenBreakGlass: () -> Unit
) {
    val root: LinearLayout
    val uriInput: EditText
    private val titleView: TextView
    private val pairButton: Button
    private val cancelButton: TextView
    private val errorLine: TextView

    init {
        val d = { v: Int -> ObexTheme.dp(activity, v) }
        root = LinearLayout(activity).apply {
            orientation = LinearLayout.VERTICAL
            gravity = Gravity.CENTER_VERTICAL
            setPadding(0, d(24), 0, d(40))
        }

        titleView = TextView(activity).apply {
            text = "Connect computer"
            setTextColor(ObexTheme.ink)
            setTextSize(TypedValue.COMPLEX_UNIT_SP, 24f)
            typeface = ObexTheme.fontMedium
            gravity = Gravity.CENTER
        }
        root.addView(titleView, ObexTheme.lpMatch(bottom = d(28)))

        val inputRow = LinearLayout(activity).apply {
            orientation = LinearLayout.HORIZONTAL
            gravity = Gravity.CENTER_VERTICAL
            background = ObexTheme.underlineBg(activity, ObexTheme.hairline, 1)
        }
        uriInput = EditText(activity).apply {
            hint = "obex://pair?…"
            setHintTextColor(ObexTheme.inkMute)
            setTextColor(ObexTheme.ink)
            setTextSize(TypedValue.COMPLEX_UNIT_SP, 14f)
            typeface = ObexTheme.fontMono
            background = null
            setPadding(0, d(14), d(8), d(14))
            isSingleLine = true
        }
        val pasteBtn = TextView(activity).apply {
            text = "Paste"
            setTextColor(ObexTheme.inkDim)
            setTextSize(TypedValue.COMPLEX_UNIT_SP, 14f)
            typeface = ObexTheme.fontMedium
            minimumHeight = d(48)
            gravity = Gravity.CENTER
            setPadding(d(12), 0, d(4), 0)
            setOnClickListener {
                val cm = activity.getSystemService(ClipboardManager::class.java)
                val clip = cm?.primaryClip?.getItemAt(0)?.coerceToText(activity)?.toString().orEmpty()
                if (clip.isNotBlank()) uriInput.setText(clip.trim())
            }
        }
        inputRow.addView(uriInput, LinearLayout.LayoutParams(0, LinearLayout.LayoutParams.WRAP_CONTENT, 1f))
        inputRow.addView(pasteBtn)
        root.addView(inputRow, ObexTheme.lpMatch(bottom = d(22)))

        pairButton = ObexTheme.ctaButton(activity, "Pair", ObexTheme.ink, ObexTheme.inkDark) {
            onPair(uriInput.text.toString())
        }
        ObexTheme.styleCta(activity, pairButton, ObexTheme.ink, ObexTheme.inkDark, false)
        root.addView(pairButton, ObexTheme.lpMatch(bottom = d(10)))

        root.addView(ObexTheme.ctaButton(activity, "Emergency kill-switch (offline)", ObexTheme.surfaceMuted, ObexTheme.ink) {
            onOpenBreakGlass()
        }, ObexTheme.lpMatch(bottom = d(10)))

        cancelButton = TextView(activity).apply {
            text = "Cancel"
            setTextColor(ObexTheme.inkDim)
            setTextSize(TypedValue.COMPLEX_UNIT_SP, 15f)
            gravity = Gravity.CENTER
            minimumHeight = d(44)
            visibility = View.GONE
            setOnClickListener { onCancel() }
        }
        root.addView(cancelButton, ObexTheme.lpMatch(bottom = d(8)))

        uriInput.addTextChangedListener(object : TextWatcher {
            override fun beforeTextChanged(s: CharSequence?, start: Int, count: Int, after: Int) {}
            override fun onTextChanged(s: CharSequence?, start: Int, before: Int, count: Int) {}
            override fun afterTextChanged(s: Editable?) {
                val ok = !s.isNullOrBlank()
                ObexTheme.styleCta(activity, pairButton, ObexTheme.ink, ObexTheme.inkDark, ok)
            }
        })

        errorLine = TextView(activity).apply {
            text = ""
            setTextColor(ObexTheme.ember)
            setTextSize(TypedValue.COMPLEX_UNIT_SP, 13f)
            gravity = Gravity.CENTER
        }
        root.addView(errorLine, ObexTheme.lpMatch())
    }

    fun setRePairMode(rePairing: Boolean) {
        titleView.text = if (rePairing) "Switch computer" else "Connect computer"
        cancelButton.visibility = if (rePairing) View.VISIBLE else View.GONE
        if (rePairing) {
            uriInput.setText("")
            errorLine.text = ""
        }
    }

    fun setBusy(busy: Boolean) {
        pairButton.text = if (busy) "Pairing…" else "Pair"
        ObexTheme.styleCta(activity, pairButton, ObexTheme.ink, ObexTheme.inkDark, !busy && uriInput.text.isNotBlank())
    }

    fun setError(msg: String) {
        errorLine.text = msg
    }
}
