package dev.obex.mobile

import android.app.Activity
import android.app.Dialog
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
