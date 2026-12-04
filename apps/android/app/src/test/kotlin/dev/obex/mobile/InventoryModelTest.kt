package dev.obex.mobile

import org.json.JSONObject
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

class InventoryModelTest {
    @Test
    fun publicKeyAlgorithmClassifierHandlesJwaAndRawNames() {
        assertTrue(InventoryParser.isRsaAlg("RS256"))
        assertTrue(InventoryParser.isRsaAlg("PS384"))
        assertTrue(InventoryParser.isRsaAlg("ssh-rsa"))
        assertFalse(InventoryParser.isRsaAlg("EdDSA"))
        assertFalse(InventoryParser.isRsaAlg("HS256"))

        assertTrue(InventoryParser.isPublicKeyAlg("RS256"))
        assertTrue(InventoryParser.isPublicKeyAlg("EdDSA"))
        assertTrue(InventoryParser.isPublicKeyAlg("ed25519"))
        assertTrue(InventoryParser.isPublicKeyAlg("ES256"))
        assertTrue(InventoryParser.isPublicKeyAlg("X25519"))
        assertTrue(InventoryParser.isPublicKeyAlg("age-x25519"))
        assertFalse(InventoryParser.isPublicKeyAlg("age-x25519-pq"))
        assertFalse(InventoryParser.isPublicKeyAlg("HS256"))
        assertFalse(InventoryParser.isPublicKeyAlg("aes-256-gcm"))
    }

    @Test
    fun parserExtractsAutoRotationAndTargets() {
        val state = JSONObject("""
            {
              "assets": [
                {
                  "id": "k1",
                  "name": "api-jwt",
                  "kind": "signing-key",
                  "scope": "repo:billing",
                  "connector": "keyring-file",
                  "currentAlg": "RS256",
                  "readiness": "hot-swap",
                  "metadata": { "rotation": "auto", "retirePolicy": "ttl", "graceSeconds": "3600" }
                }
              ],
              "plan": {
                "byAsset": {
                  "k1": { "targetAlg": "EdDSA" }
                },
                "targetAlgs": {
                  "k1": ["EdDSA", "ES256", "ES384", "ML-DSA-65", "ML-DSA-87"]
                }
              }
            }
        """.trimIndent())
        val items = InventoryParser.parse(state)
        assertEquals(1, items.size)
        assertEquals("api-jwt", items[0].label)
        assertEquals(RotationMode.AUTO, items[0].rotation)
        assertEquals("EdDSA", items[0].targetAlg)
        assertEquals(listOf("EdDSA", "ES256", "ES384", "ML-DSA-65", "ML-DSA-87"), items[0].targetAlgs)
        assertEquals("ttl", items[0].retirePolicy)
        assertEquals(3600L, items[0].graceSeconds)
        assertTrue(items[0].canAutoRotate)
        assertTrue(items[0].needsAction)
    }
}
