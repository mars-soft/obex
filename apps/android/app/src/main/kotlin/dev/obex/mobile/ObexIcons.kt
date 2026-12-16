package dev.obex.mobile

import android.app.Activity
import android.content.Context
import android.content.res.ColorStateList
import android.graphics.Canvas
import android.graphics.Color
import android.graphics.ColorFilter
import android.graphics.Paint
import android.graphics.Path
import android.graphics.PixelFormat
import android.graphics.RectF
import android.graphics.drawable.Drawable
import android.graphics.drawable.GradientDrawable
import android.graphics.drawable.RippleDrawable
import android.util.TypedValue
import android.view.Gravity
import android.view.HapticFeedbackConstants
import android.widget.ImageView
import android.widget.LinearLayout
import android.widget.TextView
import kotlin.math.cos
import kotlin.math.min
import kotlin.math.sin

object ObexIcons {
    fun rotateButton(
        activity: Activity,
        contentDesc: String,
        interactive: Boolean,
        onClick: () -> Unit
    ): ImageView {
        val d = { v: Int -> ObexTheme.dp(activity, v) }
        val stroke = Color.parseColor("#66E0AD48")
        val content = GradientDrawable().apply {
            shape = GradientDrawable.OVAL
            setColor(ObexTheme.warnTint)
            setStroke(d(1).coerceAtLeast(1), stroke)
        }
        val bg: Drawable = if (interactive) {
            val mask = GradientDrawable().apply {
                shape = GradientDrawable.OVAL
                setColor(Color.WHITE)
            }
            RippleDrawable(ColorStateList.valueOf(Color.parseColor("#44E0AD48")), content, mask)
        } else {
            content
        }
        return ImageView(activity).apply {
            setImageDrawable(RotateCircleDrawable(ObexTheme.warn))
            scaleType = ImageView.ScaleType.FIT_CENTER
            contentDescription = contentDesc
            background = bg
            val pad = d(8)
            setPadding(pad, pad, pad, pad)
            isClickable = interactive
            isFocusable = interactive
            alpha = if (interactive) 1f else 0.45f
            if (interactive) {
                setOnClickListener {
                    performHapticFeedback(HapticFeedbackConstants.CLOCK_TICK)
                    onClick()
                }
            }
        }
    }

    fun blockedBadge(activity: Activity, contentDesc: String): ImageView {
        val d = { v: Int -> ObexTheme.dp(activity, v) }
        return ImageView(activity).apply {
            setImageDrawable(BlockedCircleDrawable(ObexTheme.ember))
            scaleType = ImageView.ScaleType.FIT_CENTER
            contentDescription = contentDesc
            background = GradientDrawable().apply {
                shape = GradientDrawable.OVAL
                setColor(ObexTheme.emberTint)
            }
            val pad = d(7)
            setPadding(pad, pad, pad, pad)
        }
    }

    fun migrateBadge(activity: Activity, isCode: Boolean, contentDesc: String): ImageView {
        val d = { v: Int -> ObexTheme.dp(activity, v) }
        val fg = if (isCode) ObexTheme.cool else ObexTheme.inkDim
        val bg = if (isCode) ObexTheme.coolTint else ObexTheme.surfaceMuted
        return ImageView(activity).apply {
            setImageDrawable(MigrateDrawable(fg))
            scaleType = ImageView.ScaleType.FIT_CENTER
            contentDescription = contentDesc
            background = GradientDrawable().apply {
                shape = GradientDrawable.OVAL
                setColor(bg)
            }
            val pad = d(7)
            setPadding(pad, pad, pad, pad)
        }
    }

    fun safeBadge(activity: Activity, contentDesc: String): ImageView {
        val d = { v: Int -> ObexTheme.dp(activity, v) }
        return ImageView(activity).apply {
            setImageDrawable(SafeCheckDrawable(ObexTheme.live))
            scaleType = ImageView.ScaleType.FIT_CENTER
            contentDescription = contentDesc
            background = GradientDrawable().apply {
                shape = GradientDrawable.OVAL
                setColor(ObexTheme.surfaceMuted)
            }
            val pad = d(7)
            setPadding(pad, pad, pad, pad)
        }
    }

    fun legendRow(activity: Activity): LinearLayout {
        val d = { v: Int -> ObexTheme.dp(activity, v) }
        return LinearLayout(activity).apply {
            orientation = LinearLayout.HORIZONTAL
            gravity = Gravity.CENTER
            setPadding(0, 0, 0, d(10))
            addView(legendChip(activity, RotateCircleDrawable(ObexTheme.warn), "One-tap"))
            addView(legendChip(activity, MigrateDrawable(ObexTheme.cool), "Migrate", leftDp = 12))
            addView(legendChip(activity, BlockedCircleDrawable(ObexTheme.ember), "Vendor/unsupported", leftDp = 12))
        }
    }

    private fun legendChip(ctx: Context, icon: Drawable, label: String, leftDp: Int = 0): LinearLayout {
        val d = { v: Int -> ObexTheme.dp(ctx, v) }
        return LinearLayout(ctx).apply {
            orientation = LinearLayout.HORIZONTAL
            gravity = Gravity.CENTER_VERTICAL
            layoutParams = LinearLayout.LayoutParams(
                LinearLayout.LayoutParams.WRAP_CONTENT,
                LinearLayout.LayoutParams.WRAP_CONTENT
            ).apply { leftMargin = d(leftDp) }
            addView(ImageView(ctx).apply {
                setImageDrawable(icon)
                scaleType = ImageView.ScaleType.FIT_CENTER
            }, LinearLayout.LayoutParams(d(14), d(14)).apply { rightMargin = d(4) })
            addView(TextView(ctx).apply {
                text = label
                setTextColor(ObexTheme.inkMute)
                setTextSize(TypedValue.COMPLEX_UNIT_SP, 11f)
            })
        }
    }
}

private class RotateCircleDrawable(color: Int) : Drawable() {
    private val strokePaint = Paint(Paint.ANTI_ALIAS_FLAG).apply {
        this.color = color
        style = Paint.Style.STROKE
        strokeCap = Paint.Cap.ROUND
    }
    private val fillPaint = Paint(Paint.ANTI_ALIAS_FLAG).apply {
        this.color = color
        style = Paint.Style.FILL
    }
    private val oval = RectF()
    private val arrow = Path()

    override fun draw(canvas: Canvas) {
        val b = bounds
        val size = min(b.width(), b.height()).toFloat()
        if (size <= 0f) return
        val sw = (size * 0.12f).coerceAtLeast(1.8f)
        strokePaint.strokeWidth = sw
        val pad = sw * 1.4f
        val cx = b.exactCenterX()
        val cy = b.exactCenterY()
        val r = size / 2f - pad
        oval.set(cx - r, cy - r, cx + r, cy + r)
        // Clockwise arc ending near upper-right (-55 deg), leaving room for the arrowhead.
        canvas.drawArc(oval, 10f, 295f, false, strokePaint)

        val endRad = Math.toRadians(-55.0)
        val tipX = cx + (r * cos(endRad)).toFloat()
        val tipY = cy + (r * sin(endRad)).toFloat()
        val head = size * 0.24f
        // Clockwise tangent at -55 deg points down-right (+35 deg).
        val tanRad = Math.toRadians(35.0)
        val backX = tipX - (head * cos(tanRad)).toFloat()
        val backY = tipY - (head * sin(tanRad)).toFloat()
        val perpX = (-sin(tanRad) * head * 0.65f).toFloat()
        val perpY = (cos(tanRad) * head * 0.65f).toFloat()

        arrow.reset()
        arrow.moveTo(tipX + (head * 0.25f * cos(tanRad)).toFloat(), tipY + (head * 0.25f * sin(tanRad)).toFloat())
        arrow.lineTo(backX + perpX, backY + perpY)
        arrow.lineTo(backX - perpX, backY - perpY)
        arrow.close()
        canvas.drawPath(arrow, fillPaint)
    }

    override fun setAlpha(alpha: Int) {
        strokePaint.alpha = alpha
        fillPaint.alpha = alpha
    }

    override fun setColorFilter(cf: ColorFilter?) {
        strokePaint.colorFilter = cf
        fillPaint.colorFilter = cf
    }

    @Deprecated("Deprecated in Android API")
    override fun getOpacity(): Int = PixelFormat.TRANSLUCENT
}

private class BlockedCircleDrawable(color: Int) : Drawable() {
    private val paint = Paint(Paint.ANTI_ALIAS_FLAG).apply {
        this.color = color
        style = Paint.Style.STROKE
        strokeCap = Paint.Cap.ROUND
    }

    override fun draw(canvas: Canvas) {
        val b = bounds
        val size = min(b.width(), b.height()).toFloat()
        if (size <= 0f) return
        val sw = (size * 0.13f).coerceAtLeast(2f)
        paint.strokeWidth = sw
        val cx = b.exactCenterX()
        val cy = b.exactCenterY()
        val r = size / 2f - sw
        canvas.drawCircle(cx, cy, r, paint)
        val delta = (r * 0.7071f)
        canvas.drawLine(cx - delta, cy - delta, cx + delta, cy + delta, paint)
    }

    override fun setAlpha(alpha: Int) { paint.alpha = alpha }
    override fun setColorFilter(cf: ColorFilter?) { paint.colorFilter = cf }
    @Deprecated("Deprecated in Android API")
    override fun getOpacity(): Int = PixelFormat.TRANSLUCENT
}

private class MigrateDrawable(color: Int) : Drawable() {
    private val paint = Paint(Paint.ANTI_ALIAS_FLAG).apply {
        this.color = color
        style = Paint.Style.STROKE
        strokeCap = Paint.Cap.ROUND
        strokeJoin = Paint.Join.ROUND
    }
    private val path = Path()

    override fun draw(canvas: Canvas) {
        val b = bounds
        val size = min(b.width(), b.height()).toFloat()
        if (size <= 0f) return
        val sw = (size * 0.12f).coerceAtLeast(1.8f)
        paint.strokeWidth = sw
        val cx = b.exactCenterX()
        val cy = b.exactCenterY()
        val dx = size * 0.30f
        val dy = size * 0.24f
        val mid = size * 0.12f
        path.reset()
        // Left chevron "<"
        path.moveTo(cx - mid, cy - dy)
        path.lineTo(cx - dx, cy)
        path.lineTo(cx - mid, cy + dy)
        // Right chevron ">"
        path.moveTo(cx + mid, cy - dy)
        path.lineTo(cx + dx, cy)
        path.lineTo(cx + mid, cy + dy)
        canvas.drawPath(path, paint)
    }

    override fun setAlpha(alpha: Int) { paint.alpha = alpha }
    override fun setColorFilter(cf: ColorFilter?) { paint.colorFilter = cf }
    @Deprecated("Deprecated in Android API")
    override fun getOpacity(): Int = PixelFormat.TRANSLUCENT
}

private class SafeCheckDrawable(color: Int) : Drawable() {
    private val paint = Paint(Paint.ANTI_ALIAS_FLAG).apply {
        this.color = color
        style = Paint.Style.STROKE
        strokeCap = Paint.Cap.ROUND
        strokeJoin = Paint.Join.ROUND
    }
    private val path = Path()

    override fun draw(canvas: Canvas) {
        val b = bounds
        val size = min(b.width(), b.height()).toFloat()
        if (size <= 0f) return
        val sw = (size * 0.13f).coerceAtLeast(1.8f)
        paint.strokeWidth = sw
        val cx = b.exactCenterX()
        val cy = b.exactCenterY()
        path.reset()
        path.moveTo(cx - size * 0.26f, cy + size * 0.02f)
        path.lineTo(cx - size * 0.06f, cy + size * 0.22f)
        path.lineTo(cx + size * 0.28f, cy - size * 0.20f)
        canvas.drawPath(path, paint)
    }

    override fun setAlpha(alpha: Int) { paint.alpha = alpha }
    override fun setColorFilter(cf: ColorFilter?) { paint.colorFilter = cf }
    @Deprecated("Deprecated in Android API")
    override fun getOpacity(): Int = PixelFormat.TRANSLUCENT
}
