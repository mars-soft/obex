package dev.obex.mobile

import org.json.JSONObject
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Assert.fail
import org.junit.Test

class PairingStoreTest {
    private val validPin = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"

    @Test
    fun parsesValidIPv4HostnameAndIPv6Invites() {
        val v4 = PairingStore.parseInvite("obex://pair?host=127.0.0.1:19443&pin=sha256:$validPin&token=tok1")
        assertEquals("127.0.0.1:19443", v4.host)
        assertEquals(validPin, v4.spkiPinHex)
        assertEquals("tok1", v4.token)

        val v6 = PairingStore.parseInvite("obex://pair?host=%5B::1%5D:9443&pin=$validPin&token=tok2")
        assertEquals("[::1]:9443", v6.host)
        assertEquals(validPin, v6.spkiPinHex)

        val dup = PairingStore.parseInvite("obex://pair?host=first.example:9443&host=second.example:9443&pin=sha256:$validPin&token=tok3")
        assertEquals("first.example:9443", dup.host)
    }

    @Test
    fun rejectsSpoofedHostsAndInvalidPins() {
        val badURIs = listOf(
            "obex://pair?host=127.0.0.1:19443@evil.example:9443&pin=sha256:$validPin&token=t",
            "obex://pair?host=127.0.0.1:19443%40evil.example:9443&pin=sha256:$validPin&token=t",
            "obex://pair?host=evil.example:9443/path&pin=sha256:$validPin&token=t",
            "obex://pair?host=evil.example&pin=sha256:$validPin&token=t",
            "obex://pair?host=evil.example:99999&pin=sha256:$validPin&token=t",
            "obex://pair?host=evil.example:9443&pin=sha256:short&token=t",
            "obex://pair?host=evil.example:9443&pin=sha256:${"z".repeat(64)}&token=t",
            "https://pair?host=evil.example:9443&pin=sha256:$validPin&token=t"
        )
        for (raw in badURIs) {
            try {
                PairingStore.parseInvite(raw)
                fail("expected parseInvite to reject: $raw")
            } catch (_: IllegalArgumentException) {
            }
        }
    }

    @Test
    fun parsesInventoryItemsWithAutoAndSafeStatuses() {
        val state = JSONObject(
            """
            {
              "assets": [
                {
                  "id": "kr-1",
                  "name": "api-jwt",
                  "scope": "repo:billing",
                  "location": "billing/api-jwt.obex-keyring.json",
                  "currentAlg": "RS256",
                  "connector": "keyring-file",
                  "metadata": {
                    "kind": "key",
                    "rotation": "auto",
                    "label": "api-jwt",
                    "issuer": "Obex Keyring"
                  }
                },
                {
                  "id": "kr-2",
                  "name": "session-aead",
                  "scope": "repo:billing",
                  "location": "billing/session.obex-keyring.json",
                  "currentAlg": "aes-256-gcm",
                  "connector": "keyring-file",
                  "metadata": {
                    "kind": "key",
                    "rotation": "auto",
                    "label": "session-aead"
                  }
                }
              ],
              "plan": {
                "byAsset": {
                  "kr-1": { "targetAlg": "EdDSA", "automated": true }
                }
              }
            }
            """.trimIndent()
        )
        val items = InventoryParser.parse(state)
        assertEquals(2, items.size)
        assertTrue(items[0].needsAction)
        assertTrue(items[0].canAutoRotate)
        assertEquals("EdDSA", items[0].targetAlg)
        assertFalse(items[1].needsAction)
        assertTrue(items[1].canAutoRotate)
    }

    @Test
    fun deviceMacDerivationAndVerificationMatchesGoVectors() {
        val macKey = CryptoKeystore.deriveDeviceMacKey("test-token-256", "dev-1")
        assertEquals(32, macKey.size)
        assertEquals(
            "x6FqXJSuiRtRhKdAaCUAGfT0wdGLWHwcbuCqlxtuyRk",
            java.util.Base64.getUrlEncoder().withoutPadding().encodeToString(macKey)
        )
        val ekm = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
        val nonce = "nonce-1234567890abcdef"
        val nextNonce = "next-1234567890abcdef"
        val body = """{"profile":"pqc-evict-2026"}""".toByteArray(Charsets.UTF_8)
        assertEquals(
            "tXq7RCtZwBPjOiA-OrVUtD5TXn8mmwUtrzKrVxJqaKY",
            CryptoKeystore.computePairProof(macKey, "dev-1", "HS256", "", ekm)
        )
        assertEquals(
            "GvivKKf951qW79EipgJ8mSGTQ6ujqWIzevPG9ue--Ws",
            CryptoKeystore.macCommand(macKey, "POST", "/api/v1/profile/select", "profile_select", nonce, body)
        )
        assertFalse(
            CryptoKeystore.macCommand(macKey, "POST", "/api/v1/jobs/a/cancel", "job_cancel", nonce, ByteArray(0)) ==
                CryptoKeystore.macCommand(macKey, "POST", "/api/v1/jobs/b/cancel", "job_cancel", nonce, ByteArray(0))
        )
        assertTrue(CryptoKeystore.verifyPairAck(macKey, "dev-1", nextNonce, ekm, "XGQzV4oXnjTFQauLDNKbcZy_to0ReW37kGSGJCuhfkM"))
        assertFalse(CryptoKeystore.verifyPairAck(macKey, "dev-2", nextNonce, ekm, "XGQzV4oXnjTFQauLDNKbcZy_to0ReW37kGSGJCuhfkM"))
        assertFalse(CryptoKeystore.verifyPairAck(macKey, "dev-1", "tampered-nonce-1234", ekm, "XGQzV4oXnjTFQauLDNKbcZy_to0ReW37kGSGJCuhfkM"))
        assertTrue(CryptoKeystore.verifyStreamAck(macKey, nonce, ekm, "w04M34EAuXpofTV5yJeaQVSAQvY_Dk0NS0w0MvSlTKU"))
        assertFalse(CryptoKeystore.verifyStreamAck(macKey, "other-nonce-00000000", ekm, "w04M34EAuXpofTV5yJeaQVSAQvY_Dk0NS0w0MvSlTKU"))
        assertFalse(CryptoKeystore.verifyStreamAck(macKey, nonce, ekm, CryptoKeystore.macCommand(macKey, "GET", "/api/v1/stream", "stream", nonce, ByteArray(0))))
        val resp = """{"ok":true}""".toByteArray(Charsets.UTF_8)
        assertTrue(CryptoKeystore.verifyServerMac(macKey, 200, "profile_select", nonce, nextNonce, resp, ekm, "l8btmLqixl-EVM_7LYBBMuQhbAd4Z3QThUoTQaTzcQ0"))
        assertFalse(CryptoKeystore.verifyServerMac(macKey, 201, "profile_select", nonce, nextNonce, resp, ekm, "l8btmLqixl-EVM_7LYBBMuQhbAd4Z3QThUoTQaTzcQ0"))
        assertFalse(CryptoKeystore.verifyServerMac(macKey, 200, "profile_select", nonce, "tampered-next-1234", resp, ekm, "l8btmLqixl-EVM_7LYBBMuQhbAd4Z3QThUoTQaTzcQ0"))
        assertFalse(CryptoKeystore.verifyServerMac(macKey, 200, "profile_select", nonce, nextNonce, """{"ok":false}""".toByteArray(Charsets.UTF_8), ekm, "l8btmLqixl-EVM_7LYBBMuQhbAd4Z3QThUoTQaTzcQ0"))
    }

    @Test
    fun nonceValidationRejectsColonsAndBadLengths() {
        assertTrue(CryptoKeystore.isValidNonce("nonce-1234567890_ABCDEF"))
        assertFalse(CryptoKeystore.isValidNonce(null))
        assertFalse(CryptoKeystore.isValidNonce(""))
        assertFalse(CryptoKeystore.isValidNonce("short-nonce"))
        assertFalse(CryptoKeystore.isValidNonce("bad:nonce-1234567890"))
        assertFalse(CryptoKeystore.isValidNonce("bad nonce-1234567890"))
        assertFalse(CryptoKeystore.isValidNonce("a".repeat(129)))
    }
}
