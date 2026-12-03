package dev.obex.mobile

import android.app.Activity
import android.content.ClipData
import android.content.ClipboardManager
import android.content.Context
import org.json.JSONObject
import java.util.concurrent.ExecutorService

class NodeActions(
    private val activity: Activity,
    private val io: ExecutorService,
    private val getNode: () -> PairedNode?,
    private val getClient: () -> ObexClient?,
    private val showToast: (String) -> Unit
) {
    fun sendPath(path: String) {
        val node = getNode()
        val client = getClient()
        if (node == null || client == null) {
            copyLocal(path, "Copied to clipboard")
            return
        }
        io.execute {
            val copied = try {
                client.signedPost("clipboard", "/api/v1/clipboard", JSONObject().put("text", path), node.deviceId)
                    .optBoolean("copiedToHost")
            } catch (_: Exception) {
                false
            }
            activity.runOnUiThread {
                if (copied) showToast("Copied to node clipboard")
                else copyLocal(path, "Copied to clipboard")
            }
        }
    }

    fun copyAgentBrief() {
        val node = getNode() ?: return
        val client = getClient() ?: return
        showToast("Building fix list…")
        io.execute {
            try {
                val res = client.signedPost("prompt", "/api/v1/prompt", JSONObject(), node.deviceId)
                val text = res.optString("text")
                val copied = res.optBoolean("copiedToHost")
                activity.runOnUiThread {
                    if (copied) showToast("Fix list copied to computer")
                    else copyLocal(text, "Fix list copied — paste into AI")
                }
            } catch (e: Exception) {
                activity.runOnUiThread { showToast("Failed: ${e.message ?: "unreachable"}") }
            }
        }
    }

    fun rescan() {
        val node = getNode() ?: return
        val client = getClient() ?: return
        showToast("Scanning keys & repos…")
        io.execute {
            try {
                val res = client.signedPost("scan", "/api/v1/scan", JSONObject().put("auto", true), node.deviceId, readTimeoutMs = 60_000)
                activity.runOnUiThread { showToast("Found ${res.optInt("total")} crypto items") }
            } catch (e: Exception) {
                activity.runOnUiThread { showToast("Scan failed: ${e.message ?: "unreachable"}") }
            }
        }
    }

    fun revokeOnNode(node: PairedNode?, client: ObexClient?) {
        if (node == null || client == null) return
        io.execute {
            try {
                client.signedPost("device_revoke", "/api/v1/devices/revoke", JSONObject().put("deviceId", node.deviceId), node.deviceId)
            } catch (e: Exception) {
                activity.runOnUiThread {
                    showToast("Unpaired locally — node revoke failed (${e.message ?: "unreachable"})")
                }
            }
        }
    }

    fun syncPlaybooks(onDone: (Boolean) -> Unit = {}) {
        val node = getNode()
        val client = getClient()
        if (node == null || client == null) {
            activity.runOnUiThread { onDone(false) }
            return
        }
        io.execute {
            val ok = try {
                val res = client.signedGet("playbooks", "/api/v1/playbooks", node.deviceId)
                VaultStore.cacheSyncedPlaybooks(activity, res)
                true
            } catch (_: Exception) {
                false
            }
            activity.runOnUiThread { onDone(ok) }
        }
    }

    fun approvePlaybook(id: String, sha256: String, onDone: (Boolean, String) -> Unit) {
        val node = getNode()
        val client = getClient()
        if (node == null || client == null) {
            activity.runOnUiThread { onDone(false, "Node offline — pinned locally on phone") }
            return
        }
        io.execute {
            try {
                client.signedPost(
                    "playbook_approve",
                    "/api/v1/playbooks/approve",
                    JSONObject().put("id", id).put("sha256", sha256),
                    node.deviceId
                )
                val res = client.signedGet("playbooks", "/api/v1/playbooks", node.deviceId)
                VaultStore.cacheSyncedPlaybooks(activity, res)
                activity.runOnUiThread { onDone(true, "Approved & armed $id") }
            } catch (e: Exception) {
                activity.runOnUiThread { onDone(false, "Host approve failed: ${e.message ?: "unreachable"}") }
            }
        }
    }

    fun buildStatusRows(
        node: PairedNode,
        connState: ConnectionState,
        connError: String,
        lastEventMs: Long,
        peers: Int,
        auditVerified: Boolean
    ): List<Pair<String, String>> {
        val lastSync = if (lastEventMs > 0L) {
            val agoSec = ((System.currentTimeMillis() - lastEventMs) / 1000L).coerceAtLeast(0L)
            if (agoSec < 60) "${agoSec}s ago" else "${agoSec / 60}m ago"
        } else {
            "Never"
        }
        val rows = mutableListOf(
            "Status" to connState.label,
            "Computer" to node.host,
            "Security fingerprint" to "${node.spkiPinHex.take(16)}…",
            "Device" to node.deviceId,
            "Last sync" to lastSync,
            "Connected devices" to peers.toString(),
            "Audit log" to if (auditVerified) "Verified" else "INVALID"
        )
        if (connError.isNotBlank()) rows.add(1, "Error" to connError)
        return rows
    }

    private fun copyLocal(text: String, msg: String) {
        val cm = activity.getSystemService(Context.CLIPBOARD_SERVICE) as ClipboardManager
        cm.setPrimaryClip(ClipData.newPlainText("obex", text))
        showToast(msg)
    }
}
