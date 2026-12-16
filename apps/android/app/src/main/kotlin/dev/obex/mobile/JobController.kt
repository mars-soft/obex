package dev.obex.mobile

import android.app.Activity
import android.app.Dialog
import org.json.JSONArray
import org.json.JSONObject
import java.util.concurrent.ExecutorService

class JobController(
    private val activity: Activity,
    private val io: ExecutorService,
    private val getNode: () -> PairedNode?,
    private val getClient: () -> ObexClient?,
    private val onRunningChanged: (running: Boolean, msg: String?) -> Unit,
    private val onWhisper: (String) -> Unit
) {
    var activeJobId: String? = null
        private set
    var lastRetryableIds: List<String> = emptyList()
        private set

    private var shownAuthKey: String? = null
    private var lastAuthPrompt: JSONObject? = null
    private var authDialog: Dialog? = null

    fun onJobUpdate(job: JSONObject) {
        val id = job.optString("id")
        val status = job.optString("status")
        val msg = job.optString("currentMessage")
        val retryArr = job.optJSONArray("failedAssetIds")
        if (retryArr != null) {
            lastRetryableIds = (0 until retryArr.length()).map { retryArr.getString(it) }
        }
        val active = status in setOf("running", "backing_off", "awaiting_auth", "cancelling")
        activeJobId = if (active) id else null
        onRunningChanged(active, if (active) msg else null)

        val prompt = job.optJSONObject("activePrompt")
        if (status == "awaiting_auth" && prompt != null) {
            val key = "$id:${prompt.optString("connector")}:${prompt.optInt("stepIndex")}"
            if (shownAuthKey != key) {
                shownAuthKey = key
                lastAuthPrompt = prompt
                showPrompt(id, prompt)
            }
        }
    }

    fun onJobFinished() {
        activeJobId = null
        shownAuthKey = null
        lastAuthPrompt = null
        authDialog?.dismiss()
        authDialog = null
        onRunningChanged(false, null)
    }

    fun triggerTargeted(
        profile: String,
        ids: List<String>,
        dryRun: Boolean,
        forceAll: Boolean,
        targetAlg: String? = null,
        onStarted: () -> Unit,
        onError: () -> Unit
    ) {
        if (ids.isEmpty()) return
        val exec = {
            onStarted()
            startSwap(profile, dryRun, ids, forceAll, targetAlg, onError = onError)
        }
        if (dryRun) {
            exec()
        } else {
            val unit = if (ids.size == 1) "key" else "keys"
            val algSuffix = targetAlg?.takeIf { it.isNotBlank() }?.let { " → ${ObexTheme.formatAlg(it)}" }.orEmpty()
            val label = "${ObexTheme.profileDisplayName(profile)} · ${ids.size} $unit$algSuffix"
            BiometricGate.confirmSwap(activity, label, false) { exec() }
        }
    }

    fun triggerFullCycle(
        profile: String,
        rotatableCount: Int,
        paceSeconds: Int,
        dryRun: Boolean,
        immediate: Boolean,
        onStarted: () -> Unit,
        onError: () -> Unit
    ) {
        val exec = {
            onStarted()
            startSwap(
                profile = profile,
                dryRun = dryRun,
                assetIds = emptyList(),
                forceAll = true,
                fullCycle = true,
                paceSeconds = paceSeconds,
                immediate = immediate,
                onError = onError
            )
        }
        if (dryRun) {
            exec()
        } else {
            val modeTag = if (immediate) " · breach revoke" else " · ${paceSeconds}s pace"
            BiometricGate.confirmSwap(activity, "Full cycle · $rotatableCount keys$modeTag", immediate) { exec() }
        }
    }

    fun startSwap(
        profile: String,
        dryRun: Boolean,
        assetIds: List<String>,
        forceAll: Boolean,
        targetAlg: String? = null,
        fullCycle: Boolean = false,
        paceSeconds: Int? = null,
        immediate: Boolean = false,
        onError: () -> Unit = {}
    ) {
        val node = getNode() ?: return
        val client = getClient() ?: return
        val startMsg = when {
            dryRun && fullCycle -> "Testing full cycle…"
            dryRun -> "Running dry run…"
            fullCycle -> "Starting paced full cycle…"
            else -> "Rotating…"
        }
        onWhisper(startMsg)
        io.execute {
            try {
                val payload = JSONObject()
                    .put("profile", profile)
                    .put("dryRun", dryRun)
                    .put("async", true)
                    .put("forceAll", forceAll || fullCycle)
                if (assetIds.isNotEmpty()) payload.put("assetIds", JSONArray(assetIds))
                if (!targetAlg.isNullOrBlank()) payload.put("targetAlg", targetAlg)
                if (fullCycle) payload.put("fullCycle", true)
                if (paceSeconds != null) payload.put("paceSeconds", paceSeconds)
                if (immediate) payload.put("immediate", true)
                client.signedPost("swap", "/api/v1/swap", payload, node.deviceId)
            } catch (e: Exception) {
                activity.runOnUiThread {
                    onError()
                    onWhisper("Command failed: ${e.message ?: "unreachable"}")
                }
            }
        }
    }

    fun cancelActive() {
        val id = activeJobId ?: return
        val node = getNode() ?: return
        val client = getClient() ?: return
        onWhisper("Cancelling…")
        io.execute {
            val enc = java.net.URLEncoder.encode(id, "UTF-8")
            runCatching { client.signedPost("job_cancel", "/api/v1/jobs/$enc/cancel", JSONObject(), node.deviceId) }
        }
    }

    private fun showPrompt(jobId: String, prompt: JSONObject) {
        authDialog?.dismiss()
        authDialog = BrokerAuthSheet.show(
            activity = activity,
            prompt = prompt,
            onSubmitToken = { conn, tok -> submitAuth(jobId, conn, tok, skip = false) },
            onSkip = { conn -> submitAuth(jobId, conn, "", skip = true) },
            onCancelJob = { cancelActive() }
        )
    }

    private fun submitAuth(jobId: String, connector: String, token: String, skip: Boolean) {
        val node = getNode() ?: return
        val client = getClient() ?: return
        io.execute {
            try {
                val enc = java.net.URLEncoder.encode(jobId, "UTF-8")
                val payload = JSONObject().put("connector", connector).put("token", token).put("skip", skip)
                client.signedPost("job_auth", "/api/v1/jobs/$enc/auth", payload, node.deviceId)
            } catch (_: Exception) {
                activity.runOnUiThread {
                    shownAuthKey = null
                    onWhisper("Could not reach node · try again")
                    lastAuthPrompt?.let { if (activeJobId == jobId) showPrompt(jobId, it) }
                }
            }
        }
    }
}
