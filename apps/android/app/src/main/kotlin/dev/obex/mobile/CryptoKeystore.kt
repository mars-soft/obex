package dev.obex.mobile

import android.os.Build
import android.security.keystore.KeyGenParameterSpec
import android.security.keystore.KeyProperties
import android.security.keystore.StrongBoxUnavailableException
import android.util.Base64
import java.security.KeyPairGenerator
import java.security.KeyStore
import java.security.MessageDigest
import java.security.Signature
import java.security.spec.ECGenParameterSpec

object CryptoKeystore {
    private const val ANDROID_KEYSTORE = "AndroidKeyStore"
    private const val KEY_ALIAS = "obex_device_es256_v1"

    fun ensureKeyPair(): String {
        val ks = KeyStore.getInstance(ANDROID_KEYSTORE).apply { load(null) }
        if (!ks.containsAlias(KEY_ALIAS)) {
            val kpg = KeyPairGenerator.getInstance(KeyProperties.KEY_ALGORITHM_EC, ANDROID_KEYSTORE)
            val baseBuilder = { strongBox: Boolean ->
                KeyGenParameterSpec.Builder(KEY_ALIAS, KeyProperties.PURPOSE_SIGN)
                    .setAlgorithmParameterSpec(ECGenParameterSpec("secp256r1"))
                    .setDigests(KeyProperties.DIGEST_SHA256)
                    .apply {
                        if (strongBox && Build.VERSION.SDK_INT >= Build.VERSION_CODES.P) {
                            setIsStrongBoxBacked(true)
                        }
                    }
                    .build()
            }
            try {
                kpg.initialize(baseBuilder(true))
                kpg.generateKeyPair()
            } catch (_: StrongBoxUnavailableException) {
                kpg.initialize(baseBuilder(false))
                kpg.generateKeyPair()
            } catch (_: java.security.ProviderException) {
                kpg.initialize(baseBuilder(false))
                kpg.generateKeyPair()
            }
        }
        val pubDer = ks.getCertificate(KEY_ALIAS).publicKey.encoded
        val b64 = Base64.encodeToString(pubDer, Base64.NO_WRAP)
        val chunked = b64.chunked(64).joinToString("\n")
        return "-----BEGIN PUBLIC KEY-----\n$chunked\n-----END PUBLIC KEY-----\n"
    }

    fun signCommand(action: String, nonce: String, body: ByteArray): String {
        val ks = KeyStore.getInstance(ANDROID_KEYSTORE).apply { load(null) }
        val entry = ks.getEntry(KEY_ALIAS, null) as KeyStore.PrivateKeyEntry
        val digestHex = sha256Hex(body)
        val canonical = "$action:$nonce:$digestHex".toByteArray(Charsets.UTF_8)

        val sig = Signature.getInstance("SHA256withECDSA")
        sig.initSign(entry.privateKey)
        sig.update(canonical)
        val derSig = sig.sign()
        val p1363 = derToP1363(derSig, 32)
        return Base64.encodeToString(p1363, Base64.URL_SAFE or Base64.NO_WRAP or Base64.NO_PADDING)
    }

    fun sha256Hex(bytes: ByteArray): String {
        val digest = MessageDigest.getInstance("SHA-256").digest(bytes)
        val sb = StringBuilder(digest.size * 2)
        for (b in digest) {
            sb.append(String.format("%02x", b))
        }
        return sb.toString()
    }

    private fun derToP1363(der: ByteArray, coordLen: Int): ByteArray {
        require(der.size >= 8 && der[0].toInt() == 0x30) { "invalid DER signature" }
        var offset = 2
        if ((der[1].toInt() and 0x80) != 0) {
            offset += (der[1].toInt() and 0x7f)
        }
        require(der[offset].toInt() == 0x02) { "expected ASN.1 integer for r" }
        val rLen = der[offset + 1].toInt() and 0xff
        val rBytes = der.copyOfRange(offset + 2, offset + 2 + rLen)
        offset += 2 + rLen
        require(der[offset].toInt() == 0x02) { "expected ASN.1 integer for s" }
        val sLen = der[offset + 1].toInt() and 0xff
        val sBytes = der.copyOfRange(offset + 2, offset + 2 + sLen)

        val out = ByteArray(coordLen * 2)
        copyUnsigned(rBytes, out, 0, coordLen)
        copyUnsigned(sBytes, out, coordLen, coordLen)
        return out
    }

    private fun copyUnsigned(src: ByteArray, dst: ByteArray, dstOffset: Int, len: Int) {
        var start = 0
        while (start < src.size && src[start].toInt() == 0) start++
        val sigLen = src.size - start
        require(sigLen <= len) { "ECDSA coordinate overflow" }
        System.arraycopy(src, start, dst, dstOffset + (len - sigLen), sigLen)
    }
}
