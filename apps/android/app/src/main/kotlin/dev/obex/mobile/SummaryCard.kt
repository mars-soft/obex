package dev.obex.mobile

import android.app.Activity
import android.util.TypedValue
import android.view.Gravity
import android.view.View
import android.widget.LinearLayout
import android.widget.TextView

object SummaryCard {
    fun render(
        activity: Activity,
        hero: LinearLayout,
        allItems: List<InventoryItem>,
        activeKind: AssetKind?,
        visible: Boolean,
        onRotateAuto: (List<String>) -> Unit,
        onOpenBreakGlass: () -> Unit,
        onCopyAgentBrief: () -> Unit
    ) {
        val d = { v: Int -> ObexTheme.dp(activity, v) }
        hero.removeAllViews()
        hero.visibility = if (visible) View.VISIBLE else View.GONE
        if (!visible) return

        val scoped = if (activeKind == null) allItems else allItems.filter { it.kind == activeKind }
        val total = scoped.size
        val safe = scoped.count { !it.needsAction }
        val need = total - safe
        val autoNeeded = scoped.filter { it.needsAction && it.canAutoRotate }

        val (singular, plural, verb) = when (activeKind) {
            AssetKind.KEY -> Triple("key", "keys", "to migrate")
            AssetKind.CODE -> Triple("code pattern", "code patterns", "to refactor")
            AssetKind.SETTING -> Triple("setting", "settings", "to harden")
            null -> Triple("item", "items", "to update")
        }

        hero.addView(TextView(activity).apply {
            text = if (need > 0) need.toString() else "✓"
            setTextColor(if (need > 0) ObexTheme.ink else ObexTheme.live)
            setTextSize(TypedValue.COMPLEX_UNIT_SP, 48f)
            typeface = ObexTheme.fontLight
            gravity = Gravity.CENTER
            includeFontPadding = false
        }, ObexTheme.lpMatch(top = d(4)))

        hero.addView(TextView(activity).apply {
            text = if (need == 0) "all $plural safe" else "${if (need == 1) singular else plural} $verb"
            setTextColor(ObexTheme.inkDim)
            setTextSize(TypedValue.COMPLEX_UNIT_SP, 14f)
            gravity = Gravity.CENTER
        }, ObexTheme.lpMatch(top = d(1), bottom = d(10)))

        hero.addView(TextView(activity).apply {
            text = "$safe of $total safe"
            setTextColor(ObexTheme.inkMute)
            setTextSize(TypedValue.COMPLEX_UNIT_SP, 12f)
            typeface = ObexTheme.fontMono
        }, ObexTheme.lpMatch(bottom = d(6)))

        val pct = if (total > 0) ((safe * 100f) / total).coerceIn(0f, 100f) else 100f
        val track = LinearLayout(activity).apply {
            orientation = LinearLayout.HORIZONTAL
            setBackgroundColor(ObexTheme.hairline)
        }
        track.addView(View(activity).apply {
            setBackgroundColor(if (need == 0) ObexTheme.live else ObexTheme.ink)
        }, LinearLayout.LayoutParams(0, d(2), pct.coerceAtLeast(0.5f)))
        track.addView(View(activity), LinearLayout.LayoutParams(0, d(2), (100f - pct).coerceAtLeast(0.01f)))
        hero.addView(track, ObexTheme.lpMatch(bottom = d(12)))

        val playbooks = VaultStore.loadCachedPlaybooks(activity)
        val credIds = VaultStore.listCredentials(activity).map { it.id }.toSet()
        val armedCount = playbooks.count { BreakGlassExecutor.isPlaybookReady(activity, it, credIds) }
        val bgLabel = when {
            armedCount > 0 -> "Break glass ($armedCount armed)"
            playbooks.isNotEmpty() -> "Break glass (${playbooks.size})"
            else -> "Break glass"
        }
        val bgFill = if (armedCount > 0) ObexTheme.ember else ObexTheme.surfaceMuted

        val ctaRow = LinearLayout(activity).apply { orientation = LinearLayout.HORIZONTAL }
        ctaRow.addView(
            ObexTheme.ctaButton(activity, bgLabel, bgFill, ObexTheme.ink) { onOpenBreakGlass() },
            LinearLayout.LayoutParams(0, LinearLayout.LayoutParams.WRAP_CONTENT, 1.35f).apply { rightMargin = d(8) }
        )
        if (autoNeeded.isNotEmpty()) {
            ctaRow.addView(
                ObexTheme.ctaButton(activity, "Auto (${autoNeeded.size})", ObexTheme.surfaceMuted, ObexTheme.ink) {
                    onRotateAuto(autoNeeded.map { it.id })
                },
                LinearLayout.LayoutParams(0, LinearLayout.LayoutParams.WRAP_CONTENT, 1f)
            )
        } else {
            ctaRow.addView(
                ObexTheme.ctaButton(activity, "Agent brief", ObexTheme.surfaceMuted, ObexTheme.ink) {
                    onCopyAgentBrief()
                },
                LinearLayout.LayoutParams(0, LinearLayout.LayoutParams.WRAP_CONTENT, 1f)
            )
        }
        hero.addView(ctaRow, ObexTheme.lpMatch(bottom = d(10)))
    }
}
