package dev.obex.mobile

import obexcore.StreamHandle
import org.json.JSONObject
import java.util.concurrent.CountDownLatch
import java.util.concurrent.atomic.AtomicBoolean
import java.util.concurrent.atomic.AtomicReference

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
    @Volatile private var activeHandle: StreamHandle? = null
    @Volatile private var activeLatch: CountDownLatch? = null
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
            val lastEventId = AtomicReference("0")
            var backoffMs = 250L
            while (running.get()) {
                val done = CountDownLatch(1)
                val fatalRef = AtomicBoolean(false)
                val errMsgRef = AtomicReference("")
                activeLatch = done
                try {
                    val handle = client.openSignedStream(
                        deviceId = deviceId,
                        lastEventId = lastEventId.get(),
                        onConnected = {
                            backoffMs = 250L
                            lastEventMs = System.currentTimeMillis()
                            emitStatus(ConnectionState.LIVE, "")
                        },
                        onEvent = { id, evType, evData ->
                            lastEventMs = System.currentTimeMillis()
                            if (id.isNotBlank()) lastEventId.set(id)
                            runCatching {
                                val envelope = JSONObject(evData)
                                val payload = envelope.optJSONObject("data") ?: JSONObject()
                                val type = evType.ifBlank { envelope.optString("type") }
                                when (type) {
                                    "nonce_ready" -> client.seedNonce(payload.optString("nonce"))
                                    "state_sync" -> onState(payload)
                                    "peers" -> onPeers(payload.optInt("peers", 1))
                                    "swap_phase" -> onPhase(payload)
                                    "job_update" -> onJobUpdate(payload)
                                    "swap_complete" -> onComplete(payload)
                                }
                            }
                        },
                        onError = { fatal, message ->
                            fatalRef.set(fatal)
                            errMsgRef.set(message)
                            done.countDown()
                        }
                    )
                    activeHandle = handle
                    done.await()
                } catch (e: InterruptedException) {
                    if (!running.get()) break
                } catch (e: Exception) {
                    if (!running.get()) break
                    val msg = e.message.orEmpty()
                    if (isFatalMessage(msg)) {
                        fatalRef.set(true)
                        errMsgRef.set(msg)
                    } else {
                        errMsgRef.set(msg.ifBlank { "Connection lost" })
                    }
                } finally {
                    activeHandle?.close()
                    activeHandle = null
                    activeLatch = null
                }
                if (!running.get()) break
                val errMsg = errMsgRef.get().ifBlank { "Connection lost" }
                if (fatalRef.get() || isFatalMessage(errMsg)) {
                    emitStatus(ConnectionState.FAILED, errMsg)
                    running.set(false)
                    break
                }
                emitStatus(ConnectionState.RECONNECTING, errMsg)
                try {
                    Thread.sleep(backoffMs)
                } catch (_: InterruptedException) {
                }
                backoffMs = (backoffMs * 2).coerceAtMost(3000L)
            }
        }.apply {
            isDaemon = true
            start()
        }
    }

    fun stop() {
        running.set(false)
        activeHandle?.close()
        activeLatch?.countDown()
        thread?.interrupt()
        emitStatus(ConnectionState.IDLE, "")
    }

    private fun emitStatus(state: ConnectionState, err: String) {
        lastState = state
        lastError = err
        onStatus(state, err)
    }

    private fun isFatalMessage(msg: String): Boolean {
        if (msg.contains("HTTP 401", ignoreCase = true) && msg.contains("nonce", ignoreCase = true)) {
            return false
        }
        return msg.contains("SPKI pin", ignoreCase = true) ||
            msg.contains("X25519MLKEM768 required", ignoreCase = true) ||
            msg.contains("HTTP 401", ignoreCase = true) ||
            msg.contains("HTTP 403", ignoreCase = true) ||
            msg.contains("unknown device", ignoreCase = true) ||
            msg.contains("MAC verification failed", ignoreCase = true) ||
            msg.contains("MAC key missing", ignoreCase = true) ||
            msg.contains("HS256 device auth required", ignoreCase = true)
    }
}
