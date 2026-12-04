package dev.obex.mobile

import android.content.Context
import java.net.URI
import java.net.URLDecoder
import java.util.UUID

data class PairedNode(
    val host: String,
    val spkiPinHex: String,
    val deviceId: String
)

data class PairingInvite(
    val host: String,
    val spkiPinHex: String,
    val token: String
)

object PairingStore {
    private const val PREFS = "obex_pairing_v1"
    private const val CURRENT_AUTH_VERSION = 2
    private val HEX64 = Regex("^[0-9a-fA-F]{64}$")
    private val HOST_CHARS = Regex("^[A-Za-z0-9.\\-:\\[\\]]+$")

    fun parseInvite(rawUri: String): PairingInvite {
        val uri = try {
            URI(rawUri.trim())
        } catch (_: Exception) {
            throw IllegalArgumentException("expected obex://pair URI")
        }
        require(uri.scheme?.lowercase() == "obex" && uri.host?.lowercase() == "pair") { "expected obex://pair URI" }
        val params = parseQueryFirst(uri.rawQuery.orEmpty())
        val hostRaw = params["host"]?.trim().orEmpty()
        val pinRaw = params["pin"]?.trim().orEmpty()
        val token = params["token"]?.trim().orEmpty()
        require(hostRaw.isNotEmpty() && pinRaw.isNotEmpty() && token.isNotEmpty()) { "incomplete pairing URI" }
        val normalizedHost = validateHostPort(hostRaw)
        val pin = pinRaw.removePrefix("sha256:").lowercase()
        require(HEX64.matches(pin)) { "invalid SPKI pin format" }
        return PairingInvite(host = normalizedHost, spkiPinHex = pin, token = token)
    }

    private fun parseQueryFirst(rawQuery: String): Map<String, String> {
        if (rawQuery.isEmpty()) return emptyMap()
        val out = LinkedHashMap<String, String>()
        for (pair in rawQuery.split('&')) {
            if (pair.isEmpty()) continue
            val eq = pair.indexOf('=')
            val rawKey = if (eq >= 0) pair.substring(0, eq) else pair
            val rawVal = if (eq >= 0) pair.substring(eq + 1) else ""
            val key = URLDecoder.decode(rawKey, "UTF-8")
            if (!out.containsKey(key)) {
                out[key] = URLDecoder.decode(rawVal, "UTF-8")
            }
        }
        return out
    }

    private fun validateHostPort(raw: String): String {
        require(HOST_CHARS.matches(raw)) { "invalid host in pairing URI" }
        val parsed = try {
            URI("https://$raw")
        } catch (_: Exception) {
            throw IllegalArgumentException("pairing host must be host:port")
        }
        val h = parsed.host?.trim().orEmpty()
        val port = parsed.port
        require(
            parsed.rawUserInfo == null &&
                parsed.rawPath.isNullOrEmpty() &&
                parsed.rawQuery == null &&
                parsed.rawFragment == null &&
                h.isNotEmpty() &&
                port in 1..65535
        ) { "pairing host must be host:port" }
        val hostPart = if (h.contains(':') && !h.startsWith('[')) "[$h]" else h
        return "$hostPart:$port"
    }

    fun save(ctx: Context, node: PairedNode) {
        ctx.getSharedPreferences(PREFS, Context.MODE_PRIVATE).edit()
            .putString("host", node.host)
            .putString("pin", node.spkiPinHex)
            .putString("deviceId", node.deviceId)
            .putInt("authVersion", CURRENT_AUTH_VERSION)
            .remove("pqAuth")
            .apply()
    }

    fun load(ctx: Context): PairedNode? {
        val sp = ctx.getSharedPreferences(PREFS, Context.MODE_PRIVATE)
        if (sp.getInt("authVersion", 0) < CURRENT_AUTH_VERSION) return null
        val host = sp.getString("host", null) ?: return null
        val pin = sp.getString("pin", null) ?: return null
        val dev = sp.getString("deviceId", null) ?: return null
        return PairedNode(host = host, spkiPinHex = pin, deviceId = dev)
    }

    fun clear(ctx: Context) {
        ctx.getSharedPreferences(PREFS, Context.MODE_PRIVATE).edit().clear().apply()
        CryptoKeystore.clearDeviceMacKey(ctx)
    }

    fun getOrCreateDeviceId(ctx: Context): String {
        val sp = ctx.getSharedPreferences(PREFS, Context.MODE_PRIVATE)
        val existing = sp.getString("localDeviceId", null)
        if (existing != null) return existing
        val created = "android-" + UUID.randomUUID().toString().substring(0, 8)
        sp.edit().putString("localDeviceId", created).apply()
        return created
    }
}
