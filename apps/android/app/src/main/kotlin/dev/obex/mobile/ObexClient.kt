package dev.obex.mobile

import org.json.JSONObject
import java.io.IOException
import java.net.URL
import java.security.SecureRandom
import java.security.cert.CertificateException
import java.security.cert.X509Certificate
import java.util.concurrent.atomic.AtomicReference
import javax.net.ssl.HostnameVerifier
import javax.net.ssl.HttpsURLConnection
import javax.net.ssl.SSLContext
import javax.net.ssl.X509TrustManager

class ObexClient(
    private val host: String,
    private val spkiPinHex: String
) {
    private val sslSocketFactory = buildPinnedSSLContext(spkiPinHex).socketFactory
    private val pinnedVerifier = HostnameVerifier { _, _ -> true }
    private val cachedNonce = AtomicReference<String?>(null)

    fun seedNonce(nonce: String?) {
        if (!nonce.isNullOrBlank()) {
            cachedNonce.set(nonce)
        }
    }

    fun completePairing(token: String, deviceId: String, deviceName: String, publicPem: String): JSONObject {
        val body = JSONObject()
            .put("token", token)
            .put("deviceId", deviceId)
            .put("name", deviceName)
            .put("alg", "ES256")
            .put("publicPem", publicPem)
        return request("POST", "/api/v1/pair/complete", body.toString().toByteArray(Charsets.UTF_8), null)
    }

    fun openSignedStream(deviceId: String, lastEventId: String): HttpsURLConnection {
        val nonce = takeNonce()
        val sig = CryptoKeystore.signCommand("stream", nonce, ByteArray(0))
        val url = URL("https://$host/api/v1/stream")
        return (url.openConnection() as HttpsURLConnection).apply {
            sslSocketFactory = this@ObexClient.sslSocketFactory
            hostnameVerifier = pinnedVerifier
            requestMethod = "GET"
            connectTimeout = 5_000
            readTimeout = 45_000
            setRequestProperty("Accept", "text/event-stream")
            setRequestProperty("Cache-Control", "no-cache")
            setRequestProperty("Last-Event-ID", lastEventId)
            setRequestProperty("X-Obex-Device", deviceId)
            setRequestProperty("X-Obex-Nonce", nonce)
            setRequestProperty("X-Obex-Signature", sig)
        }
    }

    fun signedGet(action: String, path: String, deviceId: String, readTimeoutMs: Int = 15_000): JSONObject {
        val nonce = takeNonce()
        val sig = CryptoKeystore.signCommand(action, nonce, ByteArray(0))
        return try {
            request("GET", path, null, mapOf(
                "X-Obex-Device" to deviceId,
                "X-Obex-Nonce" to nonce,
                "X-Obex-Signature" to sig
            ), readTimeoutMs)
        } catch (e: IOException) {
            if (e.message?.contains("nonce", ignoreCase = true) == true) {
                val fresh = fetchFreshNonce()
                val retrySig = CryptoKeystore.signCommand(action, fresh, ByteArray(0))
                request("GET", path, null, mapOf(
                    "X-Obex-Device" to deviceId,
                    "X-Obex-Nonce" to fresh,
                    "X-Obex-Signature" to retrySig
                ), readTimeoutMs)
            } else {
                throw e
            }
        }
    }

    fun signedPost(
        action: String,
        path: String,
        payload: JSONObject,
        deviceId: String,
        readTimeoutMs: Int = 15_000
    ): JSONObject {
        val bodyBytes = payload.toString().toByteArray(Charsets.UTF_8)
        val nonce = takeNonce()
        val sig = CryptoKeystore.signCommand(action, nonce, bodyBytes)
        return try {
            request("POST", path, bodyBytes, mapOf(
                "X-Obex-Device" to deviceId,
                "X-Obex-Nonce" to nonce,
                "X-Obex-Signature" to sig
            ), readTimeoutMs)
        } catch (e: IOException) {
            if (e.message?.contains("nonce", ignoreCase = true) == true) {
                val fresh = fetchFreshNonce()
                val retrySig = CryptoKeystore.signCommand(action, fresh, bodyBytes)
                request("POST", path, bodyBytes, mapOf(
                    "X-Obex-Device" to deviceId,
                    "X-Obex-Nonce" to fresh,
                    "X-Obex-Signature" to retrySig
                ), readTimeoutMs)
            } else {
                throw e
            }
        }
    }

    private fun takeNonce(): String = cachedNonce.getAndSet(null) ?: fetchFreshNonce()

    private fun fetchFreshNonce(): String {
        val resp = request("POST", "/api/v1/auth/challenge", ByteArray(0), null)
        return resp.getString("nonce")
    }

    private fun request(
        method: String,
        path: String,
        body: ByteArray?,
        headers: Map<String, String>?,
        readTimeoutMs: Int = 15_000
    ): JSONObject {
        val url = URL("https://$host$path")
        val conn = (url.openConnection() as HttpsURLConnection).apply {
            sslSocketFactory = this@ObexClient.sslSocketFactory
            hostnameVerifier = pinnedVerifier
            requestMethod = method
            connectTimeout = 5_000
            readTimeout = readTimeoutMs
            setRequestProperty("Accept", "application/json")
            setRequestProperty("Connection", "keep-alive")
            headers?.forEach { (k, v) -> setRequestProperty(k, v) }
            if (body != null) {
                doOutput = true
                setRequestProperty("Content-Type", "application/json")
            }
        }
        if (body != null) {
            conn.outputStream.use { it.write(body) }
        }
        val code = conn.responseCode
        val next = conn.getHeaderField("X-Obex-Next-Nonce")
        if (!next.isNullOrBlank()) {
            cachedNonce.set(next)
        }
        val stream = if (code in 200..299) conn.inputStream else conn.errorStream
        val text = stream?.bufferedReader(Charsets.UTF_8)?.use { it.readText() } ?: "{}"
        if (code !in 200..299) {
            conn.disconnect()
            val msg = runCatching { JSONObject(text).optString("error") }.getOrDefault("").ifBlank { "Request failed ($code)" }
            throw IOException(msg)
        }
        return JSONObject(text)
    }

    private fun buildPinnedSSLContext(expectedPinHex: String): SSLContext {
        val tm = object : X509TrustManager {
            override fun checkClientTrusted(chain: Array<X509Certificate>, authType: String) {}
            override fun checkServerTrusted(chain: Array<X509Certificate>, authType: String) {
                if (chain.isEmpty()) throw CertificateException("no server certificate")
                val spki = chain[0].publicKey.encoded
                val actualPin = CryptoKeystore.sha256Hex(spki)
                if (!actualPin.equals(expectedPinHex, ignoreCase = true)) {
                    throw CertificateException("SPKI pin mismatch")
                }
            }
            override fun getAcceptedIssuers(): Array<X509Certificate> = emptyArray()
        }
        return SSLContext.getInstance("TLSv1.3").apply {
            init(null, arrayOf(tm), SecureRandom())
        }
    }
}
