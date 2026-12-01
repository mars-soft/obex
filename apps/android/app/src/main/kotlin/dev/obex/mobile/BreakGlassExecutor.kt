package dev.obex.mobile

import android.content.Context
import obexcore.CredentialPayload
import obexcore.CredentialSource
import obexcore.Obexcore
import obexcore.StepListener
import org.json.JSONObject

data class StepProgress(
    val stepId: String,
    val status: String,
    val message: String
)

object BreakGlassExecutor {
    fun loadCatalog(): List<ProviderCatalogItem> {
        val raw = runCatching { Obexcore.catalogJSON() }.getOrDefault("[]")
        val arr = runCatching { org.json.JSONArray(raw) }.getOrNull() ?: return emptyList()
        val out = mutableListOf<ProviderCatalogItem>()
        for (i in 0 until arr.length()) {
            val o = arr.optJSONObject(i) ?: continue
            val hostsArr = o.optJSONArray("allowedHosts")
            val hosts = mutableListOf<String>()
            if (hostsArr != null) {
                for (j in 0 until hostsArr.length()) {
                    hostsArr.optString(j).takeIf { it.isNotBlank() }?.let { hosts.add(it) }
                }
            }
            out.add(
                ProviderCatalogItem(
                    id = o.optString("id"),
                    name = o.optString("name"),
                    category = o.optString("category"),
                    authMode = o.optString("authMode", "bearer"),
                    authHeader = o.optString("authHeader", "Authorization"),
                    authPrefix = o.optString("authPrefix", "Bearer "),
                    allowedHosts = hosts,
                    allowCustomHost = o.optBoolean("allowCustomHost", false),
                    tokenSetupUrl = o.optString("tokenSetupUrl"),
                    leastPrivilegeScopes = o.optString("leastPrivilegeScopes"),
                    preflightMethod = o.optString("preflightMethod", "GET"),
                    preflightUrl = o.optString("preflightUrl"),
                    portalOnlyNote = o.optString("portalOnlyNote")
                )
            )
        }
        return out
    }

    private fun inspectSummary(pbWrap: JSONObject): JSONObject? {
        val summaryJson = runCatching { Obexcore.inspectPlaybook(pbWrap.toString()) }.getOrNull() ?: return null
        return runCatching { JSONObject(summaryJson) }.getOrNull()
    }

    fun parseCanonical(pbWrap: JSONObject): JSONObject? {
        val summary = inspectSummary(pbWrap) ?: return null
        val cj = summary.optString("canonicalJson")
        if (cj.isBlank()) return null
        return runCatching { JSONObject(cj) }.getOrNull()
    }

    fun canonicalSha256(pbWrap: JSONObject): String =
        runCatching { Obexcore.canonicalSHA256(pbWrap.toString()) }.getOrDefault("")

    fun isPlaybookArmed(ctx: Context, pbWrap: JSONObject): Boolean {
        val summary = inspectSummary(pbWrap) ?: return false
        val pbId = summary.optString("id")
        if (pbId.isBlank()) return false
        val pinned = VaultStore.localApprovedSha(ctx, pbId)
        if (pinned.isBlank()) return false
        return runCatching { Obexcore.isPlaybookPinned(pbWrap.toString(), pinned) }.getOrDefault(false)
    }

    fun isPlaybookReady(ctx: Context, pbWrap: JSONObject, credIds: Set<String>): Boolean {
        val summary = inspectSummary(pbWrap) ?: return false
        if (summary.optString("tier") != "phone-direct") return false
        val pbId = summary.optString("id")
        if (pbId.isBlank()) return false
        val pinned = VaultStore.localApprovedSha(ctx, pbId)
        if (pinned.isBlank()) return false
        val isPinned = runCatching { Obexcore.isPlaybookPinned(pbWrap.toString(), pinned) }.getOrDefault(false)
        return isPinned && requiredCredRefs(pbWrap).all { it in credIds }
    }

    fun requiredCredRefs(pbWrap: JSONObject): Set<String> {
        val summary = inspectSummary(pbWrap) ?: return emptySet()
        val arr = summary.optJSONArray("requiredCredRefs") ?: return emptySet()
        val out = linkedSetOf<String>()
        for (i in 0 until arr.length()) {
            arr.optString(i).takeIf { it.isNotBlank() }?.let { out.add(it) }
        }
        return out
    }

    fun execute(
        ctx: Context,
        pbWrap: JSONObject,
        dryRun: Boolean,
        preDecryptedCreds: Map<String, Pair<VaultCredMeta, VaultSecret>>,
        onProgress: (StepProgress) -> Unit
    ): Boolean {
        val summary = inspectSummary(pbWrap)
        if (summary == null) {
            onProgress(StepProgress("validate", "FAILED", "Invalid playbook payload (missing canonicalJson)"))
            return false
        }
        val pbId = summary.optString("id")
        val pinnedSha = if (dryRun) "" else VaultStore.localApprovedSha(ctx, pbId)

        val source = CredentialSource { ref ->
            val pair = preDecryptedCreds[ref]
                ?: throw IllegalStateException("Missing vault token: $ref")
            val (meta, sec) = pair
            CredentialPayload().apply {
                provider = meta.provider
                token = sec.token
                secretKey = sec.secretKey
                sessionToken = sec.sessionToken
                customHosts = meta.allowedHosts.joinToString(",")
            }
        }
        val listener = StepListener { stepId, status, message ->
            onProgress(StepProgress(stepId, status, message))
        }

        return try {
            val receiptJson = Obexcore.executePlaybook(pbWrap.toString(), pinnedSha, dryRun, source, listener)
            val status = runCatching { JSONObject(receiptJson).optString("status") }.getOrDefault("failed")
            status == "ok"
        } catch (e: Exception) {
            onProgress(StepProgress("approval", "FAILED", e.message ?: "Execution failed"))
            false
        }
    }

    fun testCredential(meta: VaultCredMeta, secret: VaultSecret, prov: ProviderCatalogItem): Pair<Boolean, String> {
        val payload = CredentialPayload().apply {
            provider = prov.id
            token = secret.token
            secretKey = secret.secretKey
            sessionToken = secret.sessionToken
            customHosts = if (prov.allowCustomHost) meta.allowedHosts.joinToString(",") else ""
        }
        return try {
            val msg = Obexcore.testCredential(prov.id, payload)
            true to msg
        } catch (e: Exception) {
            false to (e.message ?: "Token test failed")
        }
    }
}
