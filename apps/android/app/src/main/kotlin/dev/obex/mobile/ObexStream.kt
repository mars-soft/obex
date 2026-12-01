package dev.obex.mobile

import org.json.JSONObject
import java.io.BufferedReader
import java.io.InputStreamReader
import java.security.cert.CertificateException
import java.util.concurrent.atomic.AtomicBoolean
import javax.net.ssl.HttpsURLConnection
import javax.net.ssl.SSLException

enum class ConnectionState(val label: String) {
    IDLE("Disconnected"),
    RECONNECTING("Reconnecting"),
    FAILED("Auth / TLS failed"),
    LIVE("Connected")
}

class ObexStream(
    private val client: ObexClient,
    private val deviceId: String,
    private val onState: (JSONObject) -> Unit,
    private val onPeers: (Int) -> Unit,
    private val onPhase: (JSONObject) -> Unit,
    private val onJobUpdate: (JSONObject) -> Unit,
    private val onComplete: (JSONObject) -> Unit,
    private val onStatus: (ConnectionState, String) -> Unit
) {
    private val running = AtomicBoolean(false)
    @Volatile private var activeConn: HttpsURLConnection? = null
    @Volatile var lastState: ConnectionState = ConnectionState.IDLE
        private set
    @Volatile var lastError: String = ""
        private set
    @Volatile var lastEventMs: Long = 0L
        private set
    private var thread: Thread? = null

    fun start() {
        if (!running.compareAndSet(false, true)) return
        emitStatus(ConnectionState.RECONNECTING, "")
        thread = Thread {
            var lastEventId = "0"
            var backoffMs = 250L
            while (running.get()) {
                try {
                    val conn = client.openSignedStream(deviceId, lastEventId)
                    activeConn = conn
                    val code = conn.responseCode
                    if (code == 401 || code == 403) {
                        emitStatus(ConnectionState.FAILED, "Device rejected (HTTP $code) — re-pair required")
                        running.set(false)
                        break
                    }
                    if (code !in 200..299) {
                        throw IllegalStateException("Node returned HTTP $code")
                    }
                    backoffMs = 250L
                    lastEventMs = System.currentTimeMillis()
                    emitStatus(ConnectionState.LIVE, "")
                    val reader = BufferedReader(InputStreamReader(conn.inputStream, Charsets.UTF_8))
                    var evType = ""
                    var evData = ""
                    while (running.get()) {
                        val line = reader.readLine() ?: break
                        lastEventMs = System.currentTimeMillis()
                        when {
                            line.startsWith("id:") -> lastEventId = line.substring(3).trim()
                            line.startsWith("event:") -> evType = line.substring(6).trim()
                            line.startsWith("data:") -> evData = line.substring(5).trim()
                            line.isEmpty() && evData.isNotEmpty() -> {
                                val envelope = JSONObject(evData)
                                val payload = envelope.optJSONObject("data") ?: JSONObject()
                                when (evType) {
                                    "nonce_ready" -> client.seedNonce(payload.optString("nonce"))
                                    "state_sync" -> onState(payload)
                                    "peers" -> onPeers(payload.optInt("peers", 1))
                                    "swap_phase" -> onPhase(payload)
                                    "job_update" -> onJobUpdate(payload)
                                    "swap_complete" -> onComplete(payload)
                                }
                                evType = ""
                                evData = ""
                            }
                        }
                    }
                } catch (e: Exception) {
                    if (!running.get()) break
                    if (isFatalAuthOrPin(e)) {
                        emitStatus(ConnectionState.FAILED, e.message ?: "TLS pin or auth failure — re-pair required")
                        running.set(false)
                        break
                    }
                    emitStatus(ConnectionState.RECONNECTING, e.message ?: "Connection lost")
                    try { Thread.sleep(backoffMs) } catch (_: InterruptedException) {}
                    backoffMs = (backoffMs * 2).coerceAtMost(3000L)
                } finally {
                    activeConn?.disconnect()
                    activeConn = null
                }
            }
        }.apply {
            isDaemon = true
            start()
        }
    }

    fun stop() {
        running.set(false)
        activeConn?.disconnect()
        thread?.interrupt()
        emitStatus(ConnectionState.IDLE, "")
    }

    private fun emitStatus(state: ConnectionState, err: String) {
        lastState = state
        lastError = err
        onStatus(state, err)
    }

    private fun isFatalAuthOrPin(e: Throwable): Boolean {
        var cur: Throwable? = e
        while (cur != null) {
            if (cur is CertificateException) return true
            if (cur is SSLException && (cur.message?.contains("pin", ignoreCase = true) == true)) return true
            val msg = cur.message.orEmpty()
            if (msg.contains("SPKI pin", ignoreCase = true) || msg.contains("HTTP 401") || msg.contains("HTTP 403") || msg.contains("unknown device", ignoreCase = true)) {
                return true
            }
            cur = cur.cause
        }
        return false
    }
}
