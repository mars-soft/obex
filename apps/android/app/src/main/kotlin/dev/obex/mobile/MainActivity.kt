package dev.obex.mobile

import android.app.Activity
import android.content.Intent
import android.graphics.drawable.GradientDrawable
import android.os.Build
import android.os.Bundle
import android.util.TypedValue
import android.view.Gravity
import android.view.HapticFeedbackConstants
import android.view.View
import android.widget.FrameLayout
import android.widget.ImageView
import android.widget.LinearLayout
import android.widget.ScrollView
import android.widget.TextView
import org.json.JSONArray
import org.json.JSONObject
import java.util.concurrent.Executors

class MainActivity : Activity() {
    private val io = Executors.newSingleThreadExecutor()
    private var pairedNode: PairedNode? = null
    private var sharedClient: ObexClient? = null
    private var stream: ObexStream? = null
    private var changingNode = false

    private var selectedProfile = "pq-hybrid-2026"
    private var lastItems: List<InventoryItem> = emptyList()
    private var lastAuditVerified = true
    private var lastPeers = 1
    private var connState = ConnectionState.IDLE
    private var connError = ""
    private var lastReport: JSONObject? = null
    private var openReportOnComplete = false
    private var lastSwapTargetAlg: String? = null
    private var lastSwapForceAll = false
    private lateinit var jobController: JobController
    private lateinit var nodeActions: NodeActions

    private lateinit var liveDot: View
    private lateinit var menuButton: TextView
    private lateinit var toastPill: TextView
    private lateinit var pairScreen: PairScreen
    private lateinit var inventoryScreen: InventoryScreen
    private var toastSeq = 0

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        window.statusBarColor = ObexTheme.bg
        window.navigationBarColor = ObexTheme.bg

        buildUI()
        pairedNode = PairingStore.load(this)
        handleIncomingIntent(intent)
        renderRoute()
    }

    override fun onStart() {
        super.onStart()
        startStreamIfPaired()
    }

    override fun onStop() {
        super.onStop()
        stream?.stop()
        stream = null
    }

    override fun onNewIntent(intent: Intent) {
        super.onNewIntent(intent)
        handleIncomingIntent(intent)
    }

    @Deprecated("Handled for API 28-32 back stack")
    override fun onBackPressed() {
        if (changingNode && pairedNode != null) {
            changingNode = false
            renderRoute()
            return
        }
        if (pairedNode != null && inventoryScreen.handleBack()) return
        super.onBackPressed()
    }

    private fun handleIncomingIntent(i: Intent?) {
        PairConfirmSheet.handleIntent(
            activity = this,
            intent = i,
            currentNode = pairedNode,
            onProceed = { raw ->
                pairScreen.uriInput.setText(raw)
                executePairing(raw)
            },
            onError = { msg -> showAppToast(msg) }
        )
    }

    private fun buildUI() {
        val d = { v: Int -> ObexTheme.dp(this, v) }
        val rootContainer = LinearLayout(this).apply {
            orientation = LinearLayout.VERTICAL
            setBackgroundColor(ObexTheme.bg)
        }

        val topBar = FrameLayout(this).apply {
            minimumHeight = d(48)
            setPadding(d(20), d(46), d(20), d(8))
            setBackgroundColor(ObexTheme.bg)
        }
        val leftBrand = LinearLayout(this).apply {
            orientation = LinearLayout.HORIZONTAL
            gravity = Gravity.CENTER_VERTICAL
            minimumHeight = d(44)
            setOnClickListener { if (pairedNode != null) showNodeStatus() }
        }
        liveDot = View(this).apply {
            background = GradientDrawable().apply {
                shape = GradientDrawable.OVAL
                setColor(ObexTheme.inkFaint)
            }
        }
        val wordmark = TextView(this).apply {
            text = "obex"
            setTextColor(ObexTheme.ink)
            setTextSize(TypedValue.COMPLEX_UNIT_SP, 18f)
            typeface = ObexTheme.fontMedium
            letterSpacing = 0.04f
            setPadding(d(8), 0, 0, 0)
        }
        leftBrand.addView(liveDot, LinearLayout.LayoutParams(d(8), d(8)))
        leftBrand.addView(wordmark)

        val marsLogo = ImageView(this).apply {
            setImageResource(R.drawable.mars_mark)
            scaleType = ImageView.ScaleType.FIT_CENTER
            contentDescription = "MARS Software"
        }

        menuButton = TextView(this).apply {
            text = "•••"
            setTextColor(ObexTheme.inkDim)
            setTextSize(TypedValue.COMPLEX_UNIT_SP, 18f)
            gravity = Gravity.CENTER
            minimumWidth = d(48)
            minimumHeight = d(48)
            setOnClickListener { openOverflowSheet() }
        }
        topBar.addView(leftBrand, FrameLayout.LayoutParams(FrameLayout.LayoutParams.WRAP_CONTENT, FrameLayout.LayoutParams.WRAP_CONTENT, Gravity.START or Gravity.CENTER_VERTICAL))
        topBar.addView(marsLogo, FrameLayout.LayoutParams(d(46), d(33), Gravity.CENTER))
        topBar.addView(menuButton, FrameLayout.LayoutParams(FrameLayout.LayoutParams.WRAP_CONTENT, FrameLayout.LayoutParams.WRAP_CONTENT, Gravity.END or Gravity.CENTER_VERTICAL))
        rootContainer.addView(topBar, ObexTheme.lpMatch())

        pairScreen = PairScreen(
            activity = this,
            onPair = { executePairing(it) },
            onCancel = {
                changingNode = false
                renderRoute()
            },
            onOpenBreakGlass = { openBreakGlass() }
        )
        nodeActions = NodeActions(
            activity = this,
            io = io,
            getNode = { pairedNode },
            getClient = { getClient() },
            showToast = { showAppToast(it) }
        )
        inventoryScreen = InventoryScreen(
            activity = this,
            onSwap = { ids, dryRun, forceAll, targetAlg -> triggerTargetedSwap(ids, dryRun, forceAll, targetAlg) },
            onCancelJob = { jobController.cancelActive() },
            onOpenLastReport = { lastReport?.let { openSwapReport(it, animate = false) } },
            onCopyPath = { nodeActions.sendPath(it) },
            onOpenProtectionLevel = { openProtectionLevel() },
            onOpenBreakGlass = { openBreakGlass() },
            onCopyAgentBrief = { nodeActions.copyAgentBrief() }
        )
        jobController = JobController(
            activity = this,
            io = io,
            getNode = { pairedNode },
            getClient = { getClient() },
            onRunningChanged = { running, msg -> inventoryScreen.setRunningJob(running, msg) },
            onWhisper = { inventoryScreen.setWhisper(it) }
        )
        rootContainer.addView(inventoryScreen.stickyTopSection, ObexTheme.lpMatch())

        val scroll = ScrollView(this).apply {
            setBackgroundColor(ObexTheme.bg)
            isFillViewport = true
        }
        val body = LinearLayout(this).apply {
            orientation = LinearLayout.VERTICAL
            setPadding(d(20), 0, d(20), d(20))
        }
        body.addView(pairScreen.root, LinearLayout.LayoutParams(LinearLayout.LayoutParams.MATCH_PARENT, 0, 1f))
        body.addView(inventoryScreen.root, LinearLayout.LayoutParams(LinearLayout.LayoutParams.MATCH_PARENT, 0, 1f))
        scroll.addView(body)

        rootContainer.addView(scroll, LinearLayout.LayoutParams(LinearLayout.LayoutParams.MATCH_PARENT, 0, 1f))
        rootContainer.addView(inventoryScreen.actionBar, ObexTheme.lpMatch())

        toastPill = TextView(this).apply {
            setTextColor(ObexTheme.ink)
            setTextSize(TypedValue.COMPLEX_UNIT_SP, 13f)
            typeface = ObexTheme.fontMedium
            setPadding(d(16), d(10), d(16), d(10))
            background = GradientDrawable().apply {
                setColor(ObexTheme.sheetBg)
                setStroke(d(1), ObexTheme.hairline)
                cornerRadius = d(20).toFloat()
            }
            elevation = d(16).toFloat()
            visibility = View.GONE
        }
        val frame = FrameLayout(this).apply {
            setBackgroundColor(ObexTheme.bg)
            addView(rootContainer, FrameLayout.LayoutParams(FrameLayout.LayoutParams.MATCH_PARENT, FrameLayout.LayoutParams.MATCH_PARENT))
            addView(toastPill, FrameLayout.LayoutParams(FrameLayout.LayoutParams.WRAP_CONTENT, FrameLayout.LayoutParams.WRAP_CONTENT, Gravity.BOTTOM or Gravity.CENTER_HORIZONTAL).apply {
                bottomMargin = d(36)
            })
        }
        ObexTheme.applySystemBarInsets(this, frame, topBar, body, inventoryScreen.actionBar, toastPill)
        setContentView(frame)
    }

    private fun showAppToast(msg: String) {
        val seq = ++toastSeq
        toastPill.text = msg
        toastPill.alpha = 1f
        toastPill.visibility = View.VISIBLE
        toastPill.postDelayed({
            if (seq == toastSeq) toastPill.visibility = View.GONE
        }, 1800L)
    }

    private fun openProtectionLevel() {
        PolicySheet.show(this, selectedProfile, lastItems) { selectProfile(it) }
    }

    private fun openOverflowSheet() {
        val playbooks = VaultStore.loadCachedPlaybooks(this)
        val creds = VaultStore.listCredentials(this)
        val credIds = creds.map { it.id }.toSet()
        val armed = playbooks.count { BreakGlassExecutor.isPlaybookReady(this, it, credIds) }
        ObexSheet.showMenu(
            activity = this,
            activeProfile = selectedProfile,
            connectionLabel = connState.label,
            armedPlaybooks = armed,
            totalPlaybooks = playbooks.size,
            vaultCount = creds.size,
            onBreakGlass = { openBreakGlass() },
            onVault = { openVault() },
            onCopyAgentBrief = { nodeActions.copyAgentBrief() },
            onProtectionLevel = { openProtectionLevel() },
            onDiscover = { nodeActions.rescan() },
            onStatus = { showNodeStatus() },
            onChangeNode = { openChangeNode() },
            onUnpair = { unpairNode() }
        )
    }

    private fun openBreakGlass() {
        BreakGlassSheet.show(
            activity = this,
            io = io,
            onApproveOnNode = { id, sha, cb -> nodeActions.approvePlaybook(id, sha, cb) },
            onSyncFromNode = { cb -> nodeActions.syncPlaybooks { ok -> inventoryScreen.render(selectedProfile, lastItems); cb(ok) } },
            showToast = { showAppToast(it) }
        )
    }

    private fun openVault() {
        VaultSheet.show(this, io, { showAppToast(it) }) {
            inventoryScreen.render(selectedProfile, lastItems)
        }
    }

    private fun openChangeNode() {
        changingNode = true
        pairScreen.setRePairMode(true)
        renderRoute()
    }

    private fun unpairNode() {
        nodeActions.revokeOnNode(pairedNode, getClient())
        stream?.stop()
        stream = null
        sharedClient = null
        PairingStore.clear(this)
        pairedNode = null
        changingNode = false
        updateDot(ConnectionState.IDLE, "")
        renderRoute()
    }

    private fun showNodeStatus() {
        val n = pairedNode ?: return
        val rows = nodeActions.buildStatusRows(n, connState, connError, stream?.lastEventMs ?: 0L, lastPeers, lastAuditVerified)
        ObexSheet.showNodeStatus(this, rows, onReconnect = { reconnectStream() }, onChangeNode = { openChangeNode() })
    }

    private fun reconnectStream() {
        stream?.stop()
        stream = null
        sharedClient = null
        startStreamIfPaired()
    }

    private fun updateDot(state: ConnectionState, err: String) {
        connState = state
        connError = err
        val color = when (state) {
            ConnectionState.LIVE -> ObexTheme.live
            ConnectionState.RECONNECTING -> ObexTheme.warn
            ConnectionState.FAILED -> ObexTheme.ember
            ConnectionState.IDLE -> ObexTheme.inkFaint
        }
        (liveDot.background as? GradientDrawable)?.setColor(color)
    }

    private fun renderRoute() {
        val paired = pairedNode != null
        val showPair = !paired || changingNode
        liveDot.visibility = if (paired && !showPair) View.VISIBLE else View.GONE
        menuButton.visibility = if (paired && !showPair) View.VISIBLE else View.INVISIBLE
        pairScreen.root.visibility = if (showPair) View.VISIBLE else View.GONE
        inventoryScreen.stickyTopSection.visibility = if (!showPair) View.VISIBLE else View.GONE
        inventoryScreen.root.visibility = if (!showPair) View.VISIBLE else View.GONE
        if (showPair) {
            pairScreen.setRePairMode(paired && changingNode)
            inventoryScreen.clearSelection()
        } else {
            startStreamIfPaired()
        }
    }

    private fun triggerTargetedSwap(ids: List<String>, dryRun: Boolean, forceAll: Boolean, targetAlg: String? = null) {
        if (ids.isEmpty()) return
        val exec = {
            openReportOnComplete = true
            runSignedSwap(dryRun = dryRun, assetIds = ids, forceAll = forceAll, targetAlg = targetAlg)
        }
        if (dryRun) {
            exec()
        } else {
            val unit = if (ids.size == 1) "key" else "keys"
            val algSuffix = targetAlg?.takeIf { it.isNotBlank() }?.let { " → ${ObexTheme.formatAlg(it)}" }.orEmpty()
            val label = "${ObexTheme.profileDisplayName(selectedProfile)} · ${ids.size} $unit$algSuffix"
            BiometricGate.confirmSwap(this, label, false) { exec() }
        }
    }

    private fun getClient(): ObexClient? {
        val node = pairedNode ?: return null
        if (sharedClient == null) sharedClient = ObexClient(applicationContext, node.host, node.spkiPinHex, node.pqAuth)
        return sharedClient
    }

    private fun startStreamIfPaired() {
        val node = pairedNode ?: return
        val client = getClient() ?: return
        if (stream != null) return
        stream = ObexStream(
            client = client,
            deviceId = node.deviceId,
            onState = { st -> runOnUiThread { renderState(st) } },
            onPeers = { peers -> runOnUiThread { lastPeers = peers } },
            onPhase = { p ->
                runOnUiThread {
                    inventoryScreen.setWhisper("${p.optString("phase")} · ${p.optString("assetName")}")
                }
            },
            onJobUpdate = { j -> runOnUiThread { jobController.onJobUpdate(j) } },
            onComplete = { r ->
                runOnUiThread {
                    jobController.onJobFinished()
                    lastReport = r
                    val dryRun = r.optBoolean("dryRun")
                    if (!dryRun) inventoryScreen.clearSelection()
                    window.decorView.performHapticFeedback(HapticFeedbackConstants.CONFIRM)
                    val ok = r.optInt("succeeded")
                    val fail = r.optInt("failed")
                    val label = if (dryRun) "Dry run" else "Rotated"
                    val summary = if (fail == 0) "$label · $ok passed · Details ›" else "$label · $ok ok · $fail failed · Details ›"
                    inventoryScreen.setWhisper(summary)
                    if (openReportOnComplete || fail > 0) {
                        openReportOnComplete = false
                        openSwapReport(r, animate = true)
                    }
                }
            },
            onStatus = { state, err ->
                runOnUiThread { updateDot(state, err) }
            }
        ).also { it.start() }
    }

    private fun renderState(state: JSONObject) {
        selectedProfile = state.optString("selectedProfile", selectedProfile)
        lastPeers = state.optInt("peers", 1)
        lastAuditVerified = state.optBoolean("auditVerified", true)
        lastItems = InventoryParser.parse(state)
        state.optJSONObject("lastReport")?.let { lastReport = it }
        inventoryScreen.render(selectedProfile, lastItems)
        state.optJSONObject("activeJob")?.let { jobController.onJobUpdate(it) } ?: jobController.onJobFinished()
        nodeActions.syncPlaybooks { if (it) inventoryScreen.render(selectedProfile, lastItems) }
    }

    private fun openSwapReport(rep: JSONObject, animate: Boolean) {
        SwapReportSheet.show(
            activity = this,
            report = rep,
            animate = animate,
            retryableIds = jobController.lastRetryableIds,
            onRotateTested = { ids -> triggerTargetedSwap(ids, dryRun = false, forceAll = lastSwapForceAll, targetAlg = lastSwapTargetAlg) },
            onRetryFailed = { ids -> triggerTargetedSwap(ids, dryRun = false, forceAll = lastSwapForceAll, targetAlg = lastSwapTargetAlg) }
        )
    }

    private fun selectProfile(prof: String) {
        if (prof == selectedProfile) return
        val node = pairedNode ?: return
        val client = getClient() ?: return
        val prev = selectedProfile
        selectedProfile = prof
        inventoryScreen.render(prof, lastItems)
        io.execute {
            try {
                client.signedPost("profile_select", "/api/v1/profile/select", JSONObject().put("profile", prof), node.deviceId)
                runOnUiThread { inventoryScreen.setWhisper("Protection: ${ObexTheme.profileDisplayName(prof)}") }
            } catch (e: Exception) {
                runOnUiThread {
                    selectedProfile = prev
                    inventoryScreen.render(prev, lastItems)
                    inventoryScreen.setWhisper("Level switch failed: ${e.message ?: "unreachable"}")
                }
            }
        }
    }

    private fun runSignedSwap(dryRun: Boolean, assetIds: List<String>, forceAll: Boolean, targetAlg: String? = null) {
        val node = pairedNode ?: return
        val client = getClient() ?: return
        lastSwapTargetAlg = targetAlg
        lastSwapForceAll = forceAll
        inventoryScreen.setWhisper(if (dryRun) "Running dry run…" else "Rotating…")
        io.execute {
            try {
                val payload = JSONObject()
                    .put("profile", selectedProfile)
                    .put("dryRun", dryRun)
                    .put("async", true)
                    .put("forceAll", forceAll)
                    .put("assetIds", JSONArray(assetIds))
                if (!targetAlg.isNullOrBlank()) {
                    payload.put("targetAlg", targetAlg)
                }
                client.signedPost("swap", "/api/v1/swap", payload, node.deviceId)
            } catch (e: Exception) {
                openReportOnComplete = false
                runOnUiThread { inventoryScreen.setWhisper("Command failed: ${e.message ?: "unreachable"}") }
            }
        }
    }

    private fun executePairing(rawUri: String) {
        pairScreen.setError("")
        pairScreen.setBusy(true)
        io.execute {
            try {
                val invite = PairingStore.parseInvite(rawUri)
                val pubPem = CryptoKeystore.ensureKeyPair()
                val deviceId = PairingStore.getOrCreateDeviceId(this)
                val client = ObexClient(applicationContext, invite.host, invite.spkiPinHex, pqAuth = true)
                client.completePairing(invite.token, deviceId, Build.MODEL ?: "Android", pubPem)
                val node = PairedNode(invite.host, invite.spkiPinHex, deviceId, pqAuth = true)
                PairingStore.save(this, node)
                runOnUiThread {
                    pairScreen.setBusy(false)
                    stream?.stop()
                    stream = null
                    sharedClient = client
                    pairedNode = node
                    changingNode = false
                    renderRoute()
                }
            } catch (e: Exception) {
                runOnUiThread {
                    pairScreen.setBusy(false)
                    pairScreen.setError(e.message ?: "Could not pair with node")
                }
            }
        }
    }
}
