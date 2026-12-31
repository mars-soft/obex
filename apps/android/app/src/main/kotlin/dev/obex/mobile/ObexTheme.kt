package dev.obex.mobile

import android.content.Context
import android.content.res.ColorStateList
import android.graphics.Color
import android.graphics.Typeface
import android.graphics.drawable.GradientDrawable
import android.graphics.drawable.LayerDrawable
import android.graphics.drawable.RippleDrawable
import android.os.Build
import android.util.TypedValue
import android.view.Gravity
import android.view.HapticFeedbackConstants
import android.view.MotionEvent
import android.view.View
import android.view.WindowInsets
import android.widget.Button
import android.widget.FrameLayout
import android.widget.LinearLayout
import android.widget.ScrollView
import android.widget.TextView

object ObexTheme {
    val bg = Color.parseColor("#06070D")
    val sheetBg = Color.parseColor("#0E1019")
    val surfaceMuted = Color.parseColor("#161926")
    val ink = Color.parseColor("#F4EFE9")
    val inkDark = Color.parseColor("#06070D")
    val inkDim = Color.parseColor("#A4A8BC")
    val inkMute = Color.parseColor("#8E93A8")
    val inkFaint = Color.parseColor("#54596E")
    val hairline = Color.parseColor("#1AF4EFE9")
    val ember = Color.parseColor("#E63A2E")
    val emberTint = Color.parseColor("#24E63A2E")
    val live = Color.parseColor("#34D399")
    val cool = Color.parseColor("#60A5FA")
    val coolTint = Color.parseColor("#1A60A5FA")
    val warn = Color.parseColor("#E0AD48")
    val warnTint = Color.parseColor("#1AE0AD48")
    val inkTint = Color.parseColor("#14F4EFE9")

    val fontMedium: Typeface = Typeface.create("sans-serif-medium", Typeface.NORMAL)
    val fontLight: Typeface = Typeface.create("sans-serif-light", Typeface.NORMAL)
    val fontMono: Typeface = Typeface.MONOSPACE

    fun dp(ctx: Context, v: Int): Int = TypedValue.applyDimension(
        TypedValue.COMPLEX_UNIT_DIP, v.toFloat(), ctx.resources.displayMetrics
    ).toInt()

    fun divider(ctx: Context): View = View(ctx).apply {
        setBackgroundColor(hairline)
        layoutParams = LinearLayout.LayoutParams(
            LinearLayout.LayoutParams.MATCH_PARENT,
            dp(ctx, 1).coerceAtLeast(1)
        )
    }

    fun underlineBg(ctx: Context, color: Int, thicknessDp: Int = 2): LayerDrawable {
        val line = GradientDrawable().apply { setColor(color) }
        return LayerDrawable(arrayOf(line)).apply {
            setLayerGravity(0, Gravity.BOTTOM)
            setLayerHeight(0, dp(ctx, thicknessDp).coerceAtLeast(1))
        }
    }

    fun roundedBg(ctx: Context, fill: Int, radiusDp: Int = 8): GradientDrawable =
        GradientDrawable().apply {
            setColor(fill)
            cornerRadius = dp(ctx, radiusDp).toFloat()
        }

    fun borderedBg(ctx: Context, fill: Int, stroke: Int, radiusDp: Int = 12, strokeDp: Int = 1): GradientDrawable =
        GradientDrawable().apply {
            setColor(fill)
            setStroke(dp(ctx, strokeDp).coerceAtLeast(1), stroke)
            cornerRadius = dp(ctx, radiusDp).toFloat()
        }

    fun styleCta(ctx: Context, btn: Button, fill: Int, textColor: Int, enabled: Boolean) {
        btn.isEnabled = enabled
        if (!enabled) {
            btn.animate().cancel()
            btn.scaleX = 1f
            btn.scaleY = 1f
        }
        btn.setTextColor(if (enabled) textColor else inkMute)
        val content = roundedBg(ctx, if (enabled) fill else surfaceMuted, 8)
        if (!enabled) {
            btn.background = content
            return
        }
        val rippleColor = if (fill == ink) Color.parseColor("#3306070D") else Color.parseColor("#38F4EFE9")
        val mask = roundedBg(ctx, Color.WHITE, 8)
        btn.background = RippleDrawable(ColorStateList.valueOf(rippleColor), content, mask)
    }

    fun boundedScrollView(ctx: Context, maxHeightFraction: Float): ScrollView =
        object : ScrollView(ctx) {
            override fun onMeasure(widthMeasureSpec: Int, heightMeasureSpec: Int) {
                val maxH = (ctx.resources.displayMetrics.heightPixels * maxHeightFraction).toInt().coerceAtLeast(dp(ctx, 160))
                val capped = MeasureSpec.makeMeasureSpec(maxH, MeasureSpec.AT_MOST)
                super.onMeasure(widthMeasureSpec, capped)
            }
        }.apply {
            isVerticalScrollBarEnabled = false
        }

    fun ctaButton(ctx: Context, label: String, fill: Int, textColor: Int, onClick: () -> Unit): Button =
        Button(ctx).apply {
            text = label
            isAllCaps = false
            setTextSize(TypedValue.COMPLEX_UNIT_SP, 15f)
            typeface = fontMedium
            letterSpacing = 0.01f
            stateListAnimator = null
            minimumHeight = dp(ctx, 52)
            setPadding(dp(ctx, 16), dp(ctx, 14), dp(ctx, 16), dp(ctx, 14))
            styleCta(ctx, this, fill, textColor, true)
            setOnTouchListener { v, ev ->
                when (ev.actionMasked) {
                    MotionEvent.ACTION_DOWN -> if (v.isEnabled) v.animate().scaleX(0.975f).scaleY(0.975f).setDuration(70L).start()
                    MotionEvent.ACTION_UP, MotionEvent.ACTION_CANCEL -> v.animate().scaleX(1f).scaleY(1f).setDuration(120L).start()
                }
                false
            }
            setOnClickListener {
                performHapticFeedback(HapticFeedbackConstants.CLOCK_TICK)
                onClick()
            }
        }

    fun disclosureRow(
        ctx: Context,
        title: String,
        value: String,
        valueColor: Int,
        onClick: () -> Unit
    ): LinearLayout {
        val row = LinearLayout(ctx).apply {
            orientation = LinearLayout.HORIZONTAL
            gravity = Gravity.CENTER_VERTICAL
            minimumHeight = dp(ctx, 54)
            setPadding(0, dp(ctx, 14), 0, dp(ctx, 14))
            isClickable = true
            isFocusable = true
            setOnClickListener { onClick() }
        }
        val left = TextView(ctx).apply {
            text = title
            setTextColor(ink)
            setTextSize(TypedValue.COMPLEX_UNIT_SP, 15f)
        }
        val count = TextView(ctx).apply {
            text = value
            setTextColor(valueColor)
            setTextSize(TypedValue.COMPLEX_UNIT_SP, 15f)
            typeface = fontMono
            setPadding(0, 0, dp(ctx, 10), 0)
        }
        val chevron = TextView(ctx).apply {
            text = "›"
            setTextColor(inkFaint)
            setTextSize(TypedValue.COMPLEX_UNIT_SP, 18f)
        }
        row.addView(left, LinearLayout.LayoutParams(0, LinearLayout.LayoutParams.WRAP_CONTENT, 1f))
        row.addView(count)
        row.addView(chevron)
        return row
    }

    fun lpMatch(top: Int = 0, bottom: Int = 0): LinearLayout.LayoutParams = LinearLayout.LayoutParams(
        LinearLayout.LayoutParams.MATCH_PARENT,
        LinearLayout.LayoutParams.WRAP_CONTENT
    ).apply {
        topMargin = top
        bottomMargin = bottom
    }

    fun formatAlg(raw: String): String = when (raw.lowercase()) {
        "ssh-rsa" -> "RSA"
        "rsa-2048" -> "RSA-2048"
        "rsa-4096" -> "RSA-4096"
        "ssh-ed25519", "eddsa", "ed25519" -> "Ed25519"
        "ecdsa-p256", "ecdsa-256", "ecdsa-sha2-nistp256" -> "ECDSA P-256"
        "es256" -> "ES256 (P-256)"
        "ecdsa-p384", "ecdsa-384", "ecdsa-sha2-nistp384", "es384" -> "ECDSA-384"
        "ecdsa-p521", "ecdsa-521", "ecdsa-sha2-nistp521", "es512" -> "ECDSA-521"
        "dsa", "ssh-dss" -> "DSA"
        "dh-deprecated" -> "Weak DH"
        "ec-pairing" -> "EC Pairing"
        "ecdh-p256" -> "ECDH P-256"
        "mlkem768x25519-sha256", "sntrup761x25519-sha512", "sntrup761x25519-sha512@openssh.com" -> "PQ-Hybrid"
        "wireguard" -> "WireGuard"
        "wireguard-psk256" -> "WG-PSK"
        "aes-256-gcm" -> "AES-GCM"
        "aes-256-cbc" -> "AES-CBC"
        "aes-128-gcm" -> "AES-128"
        "aes-128-cbc" -> "AES-128-CBC"
        "chacha20-poly1305" -> "ChaCha20"
        "xchacha20-poly1305" -> "XChaCha20"
        "hs256" -> "HMAC-256"
        "hs384" -> "HMAC-384"
        "hs512" -> "HMAC-512"
        "rs256" -> "RS256"
        "x25519" -> "X25519"
        "x25519mlkem768" -> "PQ-Hybrid"
        "secp256r1mlkem768" -> "PQ-P256"
        "secp384r1mlkem1024" -> "PQ-P384"
        "tls-1.0" -> "TLS 1.0"
        "tls-1.1" -> "TLS 1.1"
        "tls-1.2" -> "TLS 1.2"
        "ml-dsa-65" -> "ML-DSA-65"
        "ml-dsa-87" -> "ML-DSA-87"
        "ml-kem-768" -> "ML-KEM-768"
        "sha1", "sha-1" -> "SHA-1"
        "md5" -> "MD5"
        "age-x25519" -> "Age-X25519"
        "age-x25519-pq" -> "Age-PQ"
        "fernet" -> "Fernet"
        else -> raw
    }

    fun applySystemBarInsets(
        ctx: Context,
        rootFrame: View,
        topBar: View,
        body: View,
        actionBar: View,
        toastPill: View
    ) {
        val baseTop = topBar.paddingTop
        val baseBodyBottom = body.paddingBottom
        val baseActionBottom = actionBar.paddingBottom
        val baseToastMargin = dp(ctx, 36)
        rootFrame.setOnApplyWindowInsetsListener { _, insets ->
            val (topInset, bottomInset) = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.R) {
                val bars = insets.getInsets(WindowInsets.Type.systemBars())
                bars.top to bars.bottom
            } else {
                @Suppress("DEPRECATION")
                insets.systemWindowInsetTop to insets.systemWindowInsetBottom
            }
            topBar.setPadding(topBar.paddingLeft, maxOf(baseTop, topInset + dp(ctx, 8)), topBar.paddingRight, topBar.paddingBottom)
            body.setPadding(body.paddingLeft, body.paddingTop, body.paddingRight, baseBodyBottom + bottomInset)
            actionBar.setPadding(actionBar.paddingLeft, actionBar.paddingTop, actionBar.paddingRight, baseActionBottom + bottomInset)
            (toastPill.layoutParams as? FrameLayout.LayoutParams)?.let { lp ->
                lp.bottomMargin = baseToastMargin + bottomInset
                toastPill.layoutParams = lp
            }
            insets
        }
        rootFrame.requestApplyInsets()
    }

    fun profileDisplayName(id: String): String = when (id) {
        "pq-hybrid-2026" -> "Normal"
        "rsa-evict-2026" -> "Replace RSA"
        "pqc-evict-2026" -> "Quantum-ready"
        "symmetric-lockdown" -> "Emergency lockdown"
        else -> id
    }

    fun profileAccentColor(id: String): Int = when (id) {
        "rsa-evict-2026" -> cool
        "pqc-evict-2026" -> warn
        "symmetric-lockdown" -> ember
        else -> ink
    }
}
