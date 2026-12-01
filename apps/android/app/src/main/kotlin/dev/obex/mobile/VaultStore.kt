package dev.obex.mobile

import android.content.Context
import android.hardware.biometrics.BiometricManager
import android.os.Build
import android.security.keystore.KeyGenParameterSpec
import android.security.keystore.KeyPermanentlyInvalidatedException
import android.security.keystore.KeyProperties
import android.security.keystore.StrongBoxUnavailableException
import android.util.Base64
import org.json.JSONArray
import org.json.JSONObject
import java.security.KeyStore
import java.security.ProviderException
import javax.crypto.Cipher
import javax.crypto.KeyGenerator
import javax.crypto.SecretKey
import javax.crypto.spec.GCMParameterSpec

data class VaultCredMeta(
    val id: String,
    val provider: String,
    val label: String,
    val authMode: String,
    val authHeader: String,
    val authPrefix: String,
    val allowedHosts: List<String>,
    val createdAt: Long
)

data class VaultSecret(
    val token: String,
    val secretKey: String = "",
    val sessionToken: String = ""
)

data class ProviderCatalogItem(
    val id: String,
    val name: String,
    val category: String,
    val authMode: String,
    val authHeader: String,
    val authPrefix: String,
    val allowedHosts: List<String>,
    val allowCustomHost: Boolean,
    val tokenSetupUrl: String,
    val leastPrivilegeScopes: String,
    val preflightMethod: String,
    val preflightUrl: String,
    val portalOnlyNote: String
)

class VaultResetException(message: String) : IllegalStateException(message)

object VaultStore {
    private const val PREFS = "obex_breakglass_vault"
    private const val KEY_CREDS = "creds_v1"
    private const val KEY_PLAYBOOKS = "playbooks_cache_v1"
    private const val KEY_APPROVALS = "phone_approvals_v1"
    private const val KEY_PROTECTION = "protection_label"
    private const val ANDROID_KEYSTORE = "AndroidKeyStore"
    private const val AES_ALIAS = "obex_breakglass_aes_v1"

    fun protectionLabel(ctx: Context): String {
        ensureVaultKey(ctx)
        return ctx.getSharedPreferences(PREFS, Context.MODE_PRIVATE)
            .getString(KEY_PROTECTION, "Hardware Keystore") ?: "Hardware Keystore"
    }

    private fun resetInvalidatedKey(ctx: Context) {
        runCatching {
            val ks = KeyStore.getInstance(ANDROID_KEYSTORE).apply { load(null) }
            if (ks.containsAlias(AES_ALIAS)) ks.deleteEntry(AES_ALIAS)
        }
        ctx.getSharedPreferences(PREFS, Context.MODE_PRIVATE).edit()
            .remove(KEY_CREDS)
            .apply()
        ensureVaultKey(ctx)
    }

    private fun ensureVaultKey(ctx: Context): SecretKey {
        val ks = KeyStore.getInstance(ANDROID_KEYSTORE).apply { load(null) }
        if (!ks.containsAlias(AES_ALIAS)) {
            val bm = ctx.getSystemService(BiometricManager::class.java)
            val canBio = Build.VERSION.SDK_INT >= Build.VERSION_CODES.R &&
                bm.canAuthenticate(BiometricManager.Authenticators.BIOMETRIC_STRONG or BiometricManager.Authenticators.DEVICE_CREDENTIAL) == BiometricManager.BIOMETRIC_SUCCESS
            val kg = KeyGenerator.getInstance(KeyProperties.KEY_ALGORITHM_AES, ANDROID_KEYSTORE)
            val buildSpec = { strongBox: Boolean, requireAuth: Boolean ->
                KeyGenParameterSpec.Builder(AES_ALIAS, KeyProperties.PURPOSE_ENCRYPT or KeyProperties.PURPOSE_DECRYPT)
                    .setBlockModes(KeyProperties.BLOCK_MODE_GCM)
                    .setEncryptionPaddings(KeyProperties.ENCRYPTION_PADDING_NONE)
                    .setKeySize(256)
                    .apply {
                        if (strongBox && Build.VERSION.SDK_INT >= Build.VERSION_CODES.P) {
                            setIsStrongBoxBacked(true)
                        }
                        if (requireAuth) {
                            setUserAuthenticationRequired(true)
                            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.R) {
                                setUserAuthenticationParameters(
                                    30,
                                    KeyProperties.AUTH_BIOMETRIC_STRONG or KeyProperties.AUTH_DEVICE_CREDENTIAL
                                )
                            }
                            setInvalidatedByBiometricEnrollment(true)
                        }
                    }
                    .build()
            }
            var label = "Hardware TEE"
            val attempts = listOf(
                Triple(true, canBio, if (canBio) "StrongBox + Biometric" else "StrongBox (set device lock)"),
                Triple(false, canBio, if (canBio) "TEE + Biometric" else "TEE (set device lock)"),
                Triple(false, false, "Hardware TEE")
            )
            var generated = false
            for ((sb, auth, lbl) in attempts) {
                try {
                    kg.init(buildSpec(sb, auth))
                    kg.generateKey()
                    label = lbl
                    generated = true
                    break
                } catch (_: StrongBoxUnavailableException) {
                } catch (_: ProviderException) {
                } catch (_: IllegalStateException) {
                }
            }
            require(generated) { "Unable to initialize Android Keystore vault key" }
            ctx.getSharedPreferences(PREFS, Context.MODE_PRIVATE).edit().putString(KEY_PROTECTION, label).apply()
        }
        return (ks.getEntry(AES_ALIAS, null) as KeyStore.SecretKeyEntry).secretKey
    }

    fun listCredentials(ctx: Context): List<VaultCredMeta> {
        val raw = ctx.getSharedPreferences(PREFS, Context.MODE_PRIVATE).getString(KEY_CREDS, null) ?: return emptyList()
        val arr = runCatching { JSONArray(raw) }.getOrNull() ?: return emptyList()
        val out = mutableListOf<VaultCredMeta>()
        for (i in 0 until arr.length()) {
            val o = arr.optJSONObject(i) ?: continue
            out.add(parseCredMeta(o))
        }
        return out
    }

    fun saveCredential(ctx: Context, meta: VaultCredMeta, secret: VaultSecret) {
        val plain = JSONObject()
            .put("token", secret.token)
            .put("secretKey", secret.secretKey)
            .put("sessionToken", secret.sessionToken)
            .toString()
            .toByteArray(Charsets.UTF_8)
        val (ivB64, ctB64) = try {
            val key = ensureVaultKey(ctx)
            val cipher = Cipher.getInstance("AES/GCM/NoPadding")
            cipher.init(Cipher.ENCRYPT_MODE, key)
            val ct = cipher.doFinal(plain)
            Base64.encodeToString(cipher.iv, Base64.NO_WRAP) to Base64.encodeToString(ct, Base64.NO_WRAP)
        } catch (_: KeyPermanentlyInvalidatedException) {
            resetInvalidatedKey(ctx)
            throw VaultResetException("Biometric enrollment changed — vault key was reset. Tap save again.")
        } finally {
            plain.fill(0)
        }

        val prefs = ctx.getSharedPreferences(PREFS, Context.MODE_PRIVATE)
        val existing = runCatching { JSONArray(prefs.getString(KEY_CREDS, "[]")) }.getOrElse { JSONArray() }
        val next = JSONArray()
        for (i in 0 until existing.length()) {
            val o = existing.optJSONObject(i) ?: continue
            if (o.optString("id") != meta.id) next.put(o)
        }
        next.put(JSONObject().apply {
            put("id", meta.id)
            put("provider", meta.provider)
            put("label", meta.label)
            put("authMode", meta.authMode)
            put("authHeader", meta.authHeader)
            put("authPrefix", meta.authPrefix)
            put("allowedHosts", JSONArray(meta.allowedHosts))
            put("createdAt", meta.createdAt)
            put("iv", ivB64)
            put("ct", ctB64)
        })
        prefs.edit().putString(KEY_CREDS, next.toString()).apply()
    }

    fun decryptCredential(ctx: Context, id: String): Pair<VaultCredMeta, VaultSecret>? {
        val raw = ctx.getSharedPreferences(PREFS, Context.MODE_PRIVATE).getString(KEY_CREDS, null) ?: return null
        val arr = runCatching { JSONArray(raw) }.getOrNull() ?: return null
        for (i in 0 until arr.length()) {
            val o = arr.optJSONObject(i) ?: continue
            if (o.optString("id") != id) continue
            val plain = try {
                val key = ensureVaultKey(ctx)
                val iv = Base64.decode(o.getString("iv"), Base64.NO_WRAP)
                val ct = Base64.decode(o.getString("ct"), Base64.NO_WRAP)
                val cipher = Cipher.getInstance("AES/GCM/NoPadding")
                cipher.init(Cipher.DECRYPT_MODE, key, GCMParameterSpec(128, iv))
                cipher.doFinal(ct)
            } catch (_: KeyPermanentlyInvalidatedException) {
                resetInvalidatedKey(ctx)
                throw VaultResetException("Biometric enrollment changed — vault reset. Re-add your break-glass tokens.")
            }
            val secJson = JSONObject(String(plain, Charsets.UTF_8))
            plain.fill(0)
            return parseCredMeta(o) to VaultSecret(
                token = secJson.optString("token"),
                secretKey = secJson.optString("secretKey"),
                sessionToken = secJson.optString("sessionToken")
            )
        }
        return null
    }

    fun decryptAll(ctx: Context, refs: Set<String>): Map<String, Pair<VaultCredMeta, VaultSecret>> {
        val out = linkedMapOf<String, Pair<VaultCredMeta, VaultSecret>>()
        for (ref in refs) {
            decryptCredential(ctx, ref)?.let { out[ref] = it }
        }
        return out
    }

    fun deleteCredential(ctx: Context, id: String) {
        val prefs = ctx.getSharedPreferences(PREFS, Context.MODE_PRIVATE)
        val existing = runCatching { JSONArray(prefs.getString(KEY_CREDS, "[]")) }.getOrElse { JSONArray() }
        val next = JSONArray()
        for (i in 0 until existing.length()) {
            val o = existing.optJSONObject(i) ?: continue
            if (o.optString("id") != id) next.put(o)
        }
        prefs.edit().putString(KEY_CREDS, next.toString()).apply()
    }

    fun approvePlaybookLocally(ctx: Context, playbookId: String, canonicalSha256: String) {
        if (playbookId.isBlank() || canonicalSha256.isBlank()) return
        val prefs = ctx.getSharedPreferences(PREFS, Context.MODE_PRIVATE)
        val obj = runCatching { JSONObject(prefs.getString(KEY_APPROVALS, "{}")) }.getOrElse { JSONObject() }
        obj.put(playbookId, canonicalSha256.lowercase())
        prefs.edit().putString(KEY_APPROVALS, obj.toString()).apply()
    }

    fun localApprovedSha(ctx: Context, playbookId: String): String {
        val raw = ctx.getSharedPreferences(PREFS, Context.MODE_PRIVATE).getString(KEY_APPROVALS, null) ?: return ""
        val obj = runCatching { JSONObject(raw) }.getOrNull() ?: return ""
        return obj.optString(playbookId)
    }

    fun cacheSyncedPlaybooks(ctx: Context, payload: JSONObject) {
        val prefs = ctx.getSharedPreferences(PREFS, Context.MODE_PRIVATE).edit()
        payload.optJSONArray("playbooks")?.let { prefs.putString(KEY_PLAYBOOKS, it.toString()) }
        prefs.apply()
    }

    fun loadCachedPlaybooks(ctx: Context): List<JSONObject> {
        val raw = ctx.getSharedPreferences(PREFS, Context.MODE_PRIVATE).getString(KEY_PLAYBOOKS, null) ?: return emptyList()
        val arr = runCatching { JSONArray(raw) }.getOrNull() ?: return emptyList()
        val out = mutableListOf<JSONObject>()
        for (i in 0 until arr.length()) {
            arr.optJSONObject(i)?.let { out.add(it) }
        }
        return out
    }

    @Volatile
    private var cachedProviders: List<ProviderCatalogItem>? = null

    fun loadProviders(ctx: Context): List<ProviderCatalogItem> {
        cachedProviders?.let { return it }
        val loaded = BreakGlassExecutor.loadCatalog()
        if (loaded.isNotEmpty()) cachedProviders = loaded
        return loaded
    }

    private fun parseCredMeta(o: JSONObject): VaultCredMeta {
        val hostsArr = o.optJSONArray("allowedHosts")
        val hosts = mutableListOf<String>()
        if (hostsArr != null) {
            for (j in 0 until hostsArr.length()) {
                hostsArr.optString(j).takeIf { it.isNotBlank() }?.let { hosts.add(it) }
            }
        }
        return VaultCredMeta(
            id = o.optString("id"),
            provider = o.optString("provider"),
            label = o.optString("label"),
            authMode = o.optString("authMode", "bearer"),
            authHeader = o.optString("authHeader", "Authorization"),
            authPrefix = o.optString("authPrefix", "Bearer "),
            allowedHosts = hosts,
            createdAt = o.optLong("createdAt", 0L)
        )
    }
}
