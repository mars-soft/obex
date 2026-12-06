package dev.obex.mobile

import android.content.Context
import android.os.Build
import android.security.keystore.KeyGenParameterSpec
import android.security.keystore.KeyProperties
import android.security.keystore.StrongBoxUnavailableException
import android.util.Base64
import java.security.KeyStore
import java.security.MessageDigest
import java.security.ProviderException
import javax.crypto.Cipher
import javax.crypto.KeyGenerator
import javax.crypto.Mac
import javax.crypto.SecretKey
import javax.crypto.spec.GCMParameterSpec
import javax.crypto.spec.SecretKeySpec

object CryptoKeystore {
    private const val ANDROID_KEYSTORE = "AndroidKeyStore"
    private const val MAC_WRAP_ALIAS = "obex_device_mac_wrap_v1"
    private const val MAC_PREFS = "obex_device_auth_v1"
    private const val KEY_MAC_IV = "mac_iv"
    private const val KEY_MAC_CT = "mac_ct"
    private const val KEY_MAC_DEV = "mac_device_id"
    private const val KEY_MAC_VER = "mac_ver"
    private val NONCE_REGEX = Regex("^[A-Za-z0-9_-]{16,128}$")

    fun isValidNonce(nonce: String?): Boolean = !nonce.isNullOrEmpty() && NONCE_REGEX.matches(nonce)

    fun deriveDeviceMacKey(token: String, deviceId: String): ByteArray =
        hmacSha256(token.toByteArray(Charsets.UTF_8), "obex-device-mac-v1:$deviceId".toByteArray(Charsets.UTF_8))

    fun computePairProof(macKey: ByteArray, deviceId: String, alg: String, publicPem: String, tlsEkm: String): String {
        val pubHash = sha256Hex(publicPem.toByteArray(Charsets.UTF_8))
        val payload = "c2s-pair:$deviceId:$alg:$pubHash:$tlsEkm".toByteArray(Charsets.UTF_8)
        return base64UrlNoPad(hmacSha256(macKey, payload))
    }

    fun macCommand(macKey: ByteArray, method: String, path: String, action: String, nonce: String, body: ByteArray): String {
        val canonical = "c2s-req:$method:$path:$action:$nonce:${sha256Hex(body)}".toByteArray(Charsets.UTF_8)
        return base64UrlNoPad(hmacSha256(macKey, canonical))
    }

    fun verifyServerMac(
        macKey: ByteArray,
        status: Int,
        action: String,
        nonce: String,
        nextNonce: String,
        body: ByteArray,
        tlsEkm: String,
        actualB64: String
    ): Boolean {
        val payload = "s2c-resp:$status:$action:$nonce:$nextNonce:${sha256Hex(body)}:$tlsEkm".toByteArray(Charsets.UTF_8)
        return verifyMac(macKey, payload, actualB64)
    }

    fun verifyPairAck(macKey: ByteArray, deviceId: String, nextNonce: String, tlsEkm: String, actualB64: String): Boolean =
        verifyMac(macKey, "s2c-pair:$deviceId:$nextNonce:$tlsEkm".toByteArray(Charsets.UTF_8), actualB64)

    fun verifyStreamAck(macKey: ByteArray, nonce: String, tlsEkm: String, actualB64: String): Boolean =
        verifyMac(macKey, "s2c-stream:$nonce:$tlsEkm".toByteArray(Charsets.UTF_8), actualB64)

    fun saveDeviceMacKey(ctx: Context, deviceId: String, macKey: ByteArray) {
        val wrapKey = ensureMacWrapKey()
        val cipher = Cipher.getInstance("AES/GCM/NoPadding")
        cipher.init(Cipher.ENCRYPT_MODE, wrapKey)
        cipher.updateAAD("obex-dev-mac-v2:$deviceId".toByteArray(Charsets.UTF_8))
        val ct = cipher.doFinal(macKey)
        ctx.getSharedPreferences(MAC_PREFS, Context.MODE_PRIVATE).edit()
            .putString(KEY_MAC_DEV, deviceId)
            .putInt(KEY_MAC_VER, 2)
            .putString(KEY_MAC_IV, Base64.encodeToString(cipher.iv, Base64.NO_WRAP))
            .putString(KEY_MAC_CT, Base64.encodeToString(ct, Base64.NO_WRAP))
            .apply()
    }

    fun loadDeviceMacKey(ctx: Context, deviceId: String): ByteArray? {
        val sp = ctx.getSharedPreferences(MAC_PREFS, Context.MODE_PRIVATE)
        val storedDev = sp.getString(KEY_MAC_DEV, null)
        if (storedDev != deviceId) return null
        val ver = sp.getInt(KEY_MAC_VER, 1)
        val ivB64 = sp.getString(KEY_MAC_IV, null) ?: return null
        val ctB64 = sp.getString(KEY_MAC_CT, null) ?: return null
        return runCatching {
            val wrapKey = ensureMacWrapKey()
            val iv = Base64.decode(ivB64, Base64.NO_WRAP)
            val ct = Base64.decode(ctB64, Base64.NO_WRAP)
            val cipher = Cipher.getInstance("AES/GCM/NoPadding")
            cipher.init(Cipher.DECRYPT_MODE, wrapKey, GCMParameterSpec(128, iv))
            if (ver >= 2) {
                cipher.updateAAD("obex-dev-mac-v2:$deviceId".toByteArray(Charsets.UTF_8))
            }
            val decrypted = cipher.doFinal(ct)
            if (decrypted.size == 32) {
                if (ver < 2) {
                    saveDeviceMacKey(ctx, deviceId, decrypted)
                }
                decrypted
            } else {
                null
            }
        }.getOrNull()
    }

    fun clearDeviceMacKey(ctx: Context) {
        ctx.getSharedPreferences(MAC_PREFS, Context.MODE_PRIVATE).edit().clear().apply()
    }

    private fun ensureMacWrapKey(): SecretKey {
        val ks = KeyStore.getInstance(ANDROID_KEYSTORE).apply { load(null) }
        if (!ks.containsAlias(MAC_WRAP_ALIAS)) {
            val kg = KeyGenerator.getInstance(KeyProperties.KEY_ALGORITHM_AES, ANDROID_KEYSTORE)
            val buildSpec = { strongBox: Boolean ->
                KeyGenParameterSpec.Builder(
                    MAC_WRAP_ALIAS,
                    KeyProperties.PURPOSE_ENCRYPT or KeyProperties.PURPOSE_DECRYPT
                )
                    .setBlockModes(KeyProperties.BLOCK_MODE_GCM)
                    .setEncryptionPaddings(KeyProperties.ENCRYPTION_PADDING_NONE)
                    .setKeySize(256)
                    .apply {
                        if (strongBox && Build.VERSION.SDK_INT >= Build.VERSION_CODES.P) {
                            setIsStrongBoxBacked(true)
                        }
                    }
                    .build()
            }
            try {
                kg.init(buildSpec(true))
                kg.generateKey()
            } catch (_: StrongBoxUnavailableException) {
                kg.init(buildSpec(false))
                kg.generateKey()
            } catch (_: ProviderException) {
                kg.init(buildSpec(false))
                kg.generateKey()
            }
        }
        return (ks.getEntry(MAC_WRAP_ALIAS, null) as KeyStore.SecretKeyEntry).secretKey
    }

    private fun hmacSha256(key: ByteArray, data: ByteArray): ByteArray {
        val mac = Mac.getInstance("HmacSHA256")
        mac.init(SecretKeySpec(key, "HmacSHA256"))
        return mac.doFinal(data)
    }

    private fun verifyMac(macKey: ByteArray, payload: ByteArray, actualB64: String): Boolean {
        if (actualB64.isBlank()) return false
        val actual = runCatching { java.util.Base64.getUrlDecoder().decode(actualB64) }.getOrNull() ?: return false
        val expected = hmacSha256(macKey, payload)
        return MessageDigest.isEqual(expected, actual)
    }

    private fun base64UrlNoPad(bytes: ByteArray): String =
        java.util.Base64.getUrlEncoder().withoutPadding().encodeToString(bytes)

    fun sha256Hex(bytes: ByteArray): String {
        val digest = MessageDigest.getInstance("SHA-256").digest(bytes)
        val sb = StringBuilder(digest.size * 2)
        for (b in digest) {
            sb.append(String.format("%02x", b))
        }
        return sb.toString()
    }
}
