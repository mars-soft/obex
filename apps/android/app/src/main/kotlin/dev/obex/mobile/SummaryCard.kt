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
        val codeNeeded = scoped.count { it.needsAction && it.kind == AssetKind.CODE }
        val manualNeeded = (need - autoNeeded.size - codeNeeded).coerceAtLeast(0)

        val (singular, plural, verb) = when (activeKind) {
            AssetKind.KEY -> Triple("key", "keys", "to update")
            AssetKind.CODE -> Triple("code reference", "code references", "to update")
            AssetKind.SETTING -> Triple("setting", "settings", "to update")
            null -> Triple("item", "items", "to update")
        }

        hero.addView(TextView(activity).apply {
            text = if (need > 0) need.toString() else "✓"
            setTextColor(if (need > 0) ObexTheme.ink else ObexTheme.live)
            setTextSize(TypedValue.COMPLEX_UNIT_SP, 48f)
            typeface = ObexTheme.fontLight
            gravity = Gravity.CENTER
            includeFontPadding = false
        }, ObexTheme.lpMatch(top = d(2)))

        val showBreakdown = need > 0 && (activeKind == null || activeKind == AssetKind.KEY)
        hero.addView(TextView(activity).apply {
            text = if (need == 0) "all $plural safe" else "${if (need == 1) singular else plural} $verb"
            setTextColor(ObexTheme.inkDim)
            setTextSize(TypedValue.COMPLEX_UNIT_SP, 14f)
            gravity = Gravity.CENTER
        }, ObexTheme.lpMatch(top = d(1), bottom = if (showBreakdown) d(4) else d(10)))

        if (showBreakdown) {
            val parts = mutableListOf<String>()
            parts.add("${autoNeeded.size} one-tap")
            if (codeNeeded > 0) parts.add("$codeNeeded code")
            if (manualNeeded > 0) parts.add("$manualNeeded manual")
            hero.addView(TextView(activity).apply {
                text = parts.joinToString("  ·  ")
                setTextColor(ObexTheme.inkMute)
                setTextSize(TypedValue.COMPLEX_UNIT_SP, 12f)
                gravity = Gravity.CENTER
            }, ObexTheme.lpMatch(bottom = d(8)))
        }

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
        val ksLabel = when {
            armedCount > 0 -> "Kill-switch ($armedCount)"
            playbooks.isNotEmpty() -> "Kill-switch"
            else -> "Kill-switch"
        }
        val ksFill = if (armedCount > 0) ObexTheme.ember else ObexTheme.surfaceMuted

        val ctaRow = LinearLayout(activity).apply { orientation = LinearLayout.HORIZONTAL }
        if (autoNeeded.isNotEmpty()) {
            val n = autoNeeded.size
            val rotLabel = if (n == 1) "Rotate 1 key" else "Rotate $n keys"
            ctaRow.addView(
                ObexTheme.ctaButton(activity, rotLabel, ObexTheme.ink, ObexTheme.inkDark) {
                    onRotateAuto(autoNeeded.map { it.id })
                },
                LinearLayout.LayoutParams(0, LinearLayout.LayoutParams.WRAP_CONTENT, 1.25f).apply { rightMargin = d(8) }
            )
        } else if (need > 0) {
            ctaRow.addView(
                ObexTheme.ctaButton(activity, "Copy fix list", ObexTheme.surfaceMuted, ObexTheme.ink) {
                    onCopyAgentBrief()
                },
                LinearLayout.LayoutParams(0, LinearLayout.LayoutParams.WRAP_CONTENT, 1.1f).apply { rightMargin = d(8) }
            )
        }
        ctaRow.addView(
            ObexTheme.ctaButton(activity, ksLabel, ksFill, ObexTheme.ink) { onOpenBreakGlass() },
            LinearLayout.LayoutParams(0, LinearLayout.LayoutParams.WRAP_CONTENT, 1f)
        )
        hero.addView(ctaRow, ObexTheme.lpMatch(bottom = d(10)))
    }
}
