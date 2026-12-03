package dev.obex.mobile

import android.content.Context
import obexcore.Obexcore
import obexcore.StreamHandle
import obexcore.StreamListener
import org.json.JSONObject
import java.io.IOException
import java.util.concurrent.atomic.AtomicBoolean
import java.util.concurrent.atomic.AtomicReference

class ObexClient(
    context: Context,
    private val host: String,
    private val spkiPinHex: String,
    private val pqAuth: Boolean = false
) {
    private data class RawNodeResponse(
        val status: Int,
        val body: String,
        val nextNonce: String,
        val serverMac: String,
        val tlsCurve: String,
        val tlsEkm: String
    )

    private val appContext = context.applicationContext
    private val cachedNonce = AtomicReference<String?>(null)

    fun seedNonce(nonce: String?) {
        if (CryptoKeystore.isValidNonce(nonce)) {
            cachedNonce.set(nonce)
        }
    }

    fun completePairing(token: String, deviceId: String, deviceName: String, publicPem: String): JSONObject {
        val macKey = CryptoKeystore.deriveDeviceMacKey(token, deviceId)
        try {
            val raw = try {
                Obexcore.pinnedNodePairComplete(
                    "https://$host/api/v1/pair/complete",
                    spkiPinHex,
                    token,
                    deviceId,
                    deviceName,
                    "ES256+HS256",
                    publicPem,
                    15_000L
                )
            } catch (e: Exception) {
                throw IOException(e.message ?: "Node pairing failed", e)
            }
            val res = parseNodeResponse(raw)
            if (!CryptoKeystore.verifyPairAck(macKey, deviceId, res.nextNonce, res.tlsEkm, res.serverMac)) {
                throw IOException("Server pairing MAC verification failed")
            }
            seedNonce(res.nextNonce)
            CryptoKeystore.saveDeviceMacKey(appContext, deviceId, macKey)
            return JSONObject(res.body.ifBlank { "{}" })
        } finally {
            macKey.fill(0)
        }
    }

    fun openSignedStream(
        deviceId: String,
        lastEventId: String,
        onConnected: () -> Unit,
        onEvent: (String, String, String) -> Unit,
        onError: (Boolean, String) -> Unit
    ): StreamHandle {
        val macKey = requireMacKey(deviceId)
        val nonce = fetchFreshNonce()
        val sig = CryptoKeystore.signCommand("stream", nonce, ByteArray(0))
        val headers = JSONObject()
            .put("Accept", "text/event-stream")
            .put("Cache-Control", "no-cache")
            .put("Last-Event-ID", lastEventId)
            .put("X-Obex-Device", deviceId)
            .put("X-Obex-Nonce", nonce)
            .put("X-Obex-Signature", sig)
        if (macKey != null) {
            headers.put("X-Obex-Mac", CryptoKeystore.macCommand(macKey, "stream", nonce, ByteArray(0)))
        }
        val handleRef = AtomicReference<StreamHandle?>(null)
        val rejected = AtomicBoolean(false)
        val listener = object : StreamListener {
            override fun onConnected(serverMac: String?, tlsEkm: String?): Boolean {
                if (macKey != null) {
                    val ok = CryptoKeystore.verifyStreamAck(macKey, nonce, tlsEkm.orEmpty(), serverMac.orEmpty())
                    macKey.fill(0)
                    if (!ok) {
                        rejected.set(true)
                        handleRef.get()?.close()
                        onError(true, "Server stream MAC verification failed — re-pair required")
                        return false
                    }
                }
                onConnected()
                return true
            }

            override fun onEvent(id: String?, eventType: String?, data: String?) {
                if (rejected.get()) return
                onEvent(id.orEmpty(), eventType.orEmpty(), data.orEmpty())
            }

            override fun onError(fatal: Boolean, message: String?) {
                macKey?.fill(0)
                onError(fatal, message.orEmpty())
            }
        }
        val handle = Obexcore.startPinnedNodeStream(
            "https://$host/api/v1/stream",
            spkiPinHex,
            headers.toString(),
            listener
        )
        handleRef.set(handle)
        if (rejected.get()) {
            handle.close()
        }
        return handle
    }

    fun signedGet(action: String, path: String, deviceId: String, readTimeoutMs: Int = 15_000): JSONObject =
        signedRequest("GET", action, path, null, deviceId, readTimeoutMs)

    fun signedPost(
        action: String,
        path: String,
        payload: JSONObject,
        deviceId: String,
        readTimeoutMs: Int = 15_000
    ): JSONObject =
        signedRequest("POST", action, path, payload.toString(), deviceId, readTimeoutMs)

    private fun requireMacKey(deviceId: String): ByteArray? {
        val key = CryptoKeystore.loadDeviceMacKey(appContext, deviceId)
        if (pqAuth && key == null) {
            throw IOException("Device MAC key missing — re-pair required")
        }
        return key
    }

    private fun signedRequest(
        method: String,
        action: String,
        path: String,
        bodyStr: String?,
        deviceId: String,
        readTimeoutMs: Int
    ): JSONObject {
        val macKey = requireMacKey(deviceId)
        val bodyBytes = bodyStr?.toByteArray(Charsets.UTF_8) ?: ByteArray(0)
        fun executeWithNonce(nonce: String): JSONObject {
            val sig = CryptoKeystore.signCommand(action, nonce, bodyBytes)
            val headers = linkedMapOf(
                "X-Obex-Device" to deviceId,
                "X-Obex-Nonce" to nonce,
                "X-Obex-Signature" to sig
            )
            if (macKey != null) {
                headers["X-Obex-Mac"] = CryptoKeystore.macCommand(macKey, action, nonce, bodyBytes)
            }
            val res = rawRequest(method, path, bodyStr, headers, readTimeoutMs)
            if (macKey != null && !CryptoKeystore.verifyServerMac(
                    macKey,
                    res.status,
                    action,
                    nonce,
                    res.nextNonce,
                    res.body.toByteArray(Charsets.UTF_8),
                    res.tlsEkm,
                    res.serverMac
                )
            ) {
                throw IOException("Server response MAC verification failed")
            }
            seedNonce(res.nextNonce)
            return JSONObject(res.body.ifBlank { "{}" })
        }
        try {
            return try {
                executeWithNonce(takeNonce())
            } catch (e: IOException) {
                if (e.message?.contains("nonce", ignoreCase = true) == true) {
                    executeWithNonce(fetchFreshNonce())
                } else {
                    throw e
                }
            }
        } finally {
            macKey?.fill(0)
        }
    }

    private fun takeNonce(): String = cachedNonce.getAndSet(null) ?: fetchFreshNonce()

    private fun fetchFreshNonce(): String {
        val res = rawRequest("POST", "/api/v1/auth/challenge", "", emptyMap(), 15_000)
        val nonce = JSONObject(res.body).optString("nonce", "")
        if (!CryptoKeystore.isValidNonce(nonce)) {
            throw IOException("Invalid challenge nonce")
        }
        return nonce
    }

    private fun rawRequest(
        method: String,
        path: String,
        body: String?,
        headers: Map<String, String>,
        readTimeoutMs: Int
    ): RawNodeResponse {
        val headersObj = JSONObject()
        headersObj.put("Accept", "application/json")
        for ((k, v) in headers) {
            headersObj.put(k, v)
        }
        if (body != null) {
            headersObj.put("Content-Type", "application/json")
        }
        val raw = try {
            Obexcore.pinnedNodeRequest(
                method,
                "https://$host$path",
                spkiPinHex,
                headersObj.toString(),
                body.orEmpty(),
                readTimeoutMs.toLong()
            )
        } catch (e: Exception) {
            throw IOException(e.message ?: "Node request failed", e)
        }
        return parseNodeResponse(raw)
    }

    private fun parseNodeResponse(raw: String): RawNodeResponse {
        val env = JSONObject(raw)
        val status = env.optInt("status", 0)
        val respBody = env.optString("body", "")
        if (status !in 200..299) {
            val msg = runCatching { JSONObject(respBody).optString("error") }
                .getOrDefault("")
                .ifBlank { "Request failed ($status)" }
            throw IOException(msg)
        }
        return RawNodeResponse(
            status = status,
            body = respBody,
            nextNonce = env.optString("nextNonce", ""),
            serverMac = env.optString("serverMac", ""),
            tlsCurve = env.optString("tlsCurve", ""),
            tlsEkm = env.optString("tlsEkm", "")
        )
    }
}
