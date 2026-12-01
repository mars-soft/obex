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
}
