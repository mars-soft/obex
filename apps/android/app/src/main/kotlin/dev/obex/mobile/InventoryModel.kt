package dev.obex.mobile

import org.json.JSONObject

enum class AssetKind(val label: String) {
    KEY("Keys"),
    CODE("Code"),
    SETTING("Settings")
}

enum class RotationMode(val label: String) {
    AUTO("Auto"),
    GUIDED("Guided"),
    MANUAL("Manual"),
    VENDOR("Vendor")
}

enum class GroupBy(val label: String) {
    PROJECT("Project"),
    MACHINE("Machine"),
    ISSUER("Provider"),
    NONE("Flat")
}

data class InventoryItem(
    val id: String,
    val label: String,
    val kind: AssetKind,
    val issuer: String,
    val rotation: RotationMode,
    val readiness: String = "",
    val purpose: String,
    val usedBy: String,
    val impact: String,
    val sourceNotes: String,
    val scope: String,
    val location: String,
    val absPath: String,
    val connector: String,
    val files: List<String>,
    val absFiles: List<String>,
    val count: Int,
    val currentAlg: String,
    val targetAlg: String?,
    val targetAlgs: List<String> = emptyList(),
    val retirePolicy: String = "",
    val graceSeconds: Long = 0L,
    val tags: Set<String>
) {
    val needsAction: Boolean get() = targetAlg != null
    val canAutoRotate: Boolean get() = rotation == RotationMode.AUTO
    val isVendorOrUnsupported: Boolean get() = rotation == RotationMode.VENDOR || readiness == "vendor-locked"

    fun matchesQuery(q: String): Boolean {
        if (q.isBlank()) return true
        val l = q.lowercase()
        return label.lowercase().contains(l) ||
            issuer.lowercase().contains(l) ||
            scope.lowercase().contains(l) ||
            purpose.lowercase().contains(l) ||
            usedBy.lowercase().contains(l) ||
            location.lowercase().contains(l) ||
            currentAlg.lowercase().contains(l) ||
            (targetAlg?.lowercase()?.contains(l) == true) ||
            tags.any { it.contains(l) } ||
            files.any { it.lowercase().contains(l) }
    }

    fun groupKeysFor(groupBy: GroupBy): List<String> = when (groupBy) {
        GroupBy.NONE -> listOf("All")
        GroupBy.MACHINE -> tags.filter { it.startsWith("machine:") }
            .map { it.removePrefix("machine:") }
            .ifEmpty { if (scope.startsWith("host:")) listOf(scope.removePrefix("host:")) else listOf("Other") }
        GroupBy.PROJECT -> tags.filter { it.startsWith("project:") }
            .map { it.removePrefix("project:") }
            .ifEmpty { if (scope.startsWith("repo:")) listOf(scope.removePrefix("repo:")) else listOf("Host & Fleet") }
        GroupBy.ISSUER -> listOf(issuer.ifBlank { "Other" })
    }

    fun whereLabel(): String = when {
        scope.startsWith("host:") -> scope.removePrefix("host:")
        scope.startsWith("repo:") -> scope.removePrefix("repo:")
        scope.startsWith("tls:") -> scope.removePrefix("tls:")
        scope.startsWith("broker:") -> issuer.ifBlank { scope.removePrefix("broker:") }
        else -> scope
    }
}

object InventoryParser {
    fun parse(state: JSONObject): List<InventoryItem> {
        val raw = state.optJSONArray("assets") ?: return emptyList()
        val planObj = state.optJSONObject("plan")
        val byAsset = planObj?.optJSONObject("byAsset") ?: JSONObject()
        val targetAlgsMap = planObj?.optJSONObject("targetAlgs") ?: JSONObject()
        val out = ArrayList<InventoryItem>(raw.length())
        for (i in 0 until raw.length()) {
            val a = raw.getJSONObject(i)
            val id = a.optString("id")
            val meta = a.optJSONObject("metadata") ?: JSONObject()
            val hint = byAsset.optJSONObject(id)
            val scope = a.optString("scope")

            val kind = when (meta.optString("kind").lowercase()) {
                "code" -> AssetKind.CODE
                "setting" -> AssetKind.SETTING
                else -> AssetKind.KEY
            }
            val readiness = a.optString("readiness").lowercase()
            val rotation = when {
                readiness == "vendor-locked" || meta.optString("rotation").lowercase() == "vendor" -> RotationMode.VENDOR
                meta.optString("rotation").lowercase() == "auto" -> RotationMode.AUTO
                meta.optString("rotation").lowercase() == "guided" -> RotationMode.GUIDED
                else -> RotationMode.MANUAL
            }
            val tags = meta.optString("tags")
                .split(",")
                .map { it.trim().lowercase() }
                .filter { it.isNotEmpty() }
                .toMutableSet()
            if (scope.startsWith("host:")) tags.add("machine:${scope.removePrefix("host:").lowercase()}")
            if (scope.startsWith("repo:")) tags.add("project:${scope.removePrefix("repo:").lowercase()}")

            val files = meta.optString("files")
                .split("\n")
                .map { it.trim() }
                .filter { it.isNotEmpty() }
            val absFiles = meta.optString("absFiles")
                .split("\n")
                .map { it.trim() }
                .filter { it.isNotEmpty() }

            val issuer = meta.optString("issuer").ifBlank { inferIssuer(scope, a.optString("connector")) }
            val targetAlg = hint?.optString("targetAlg")?.takeIf { it.isNotBlank() }
            val targetAlgArr = targetAlgsMap.optJSONArray(id)
            val targetAlgs = ArrayList<String>()
            if (targetAlgArr != null) {
                for (j in 0 until targetAlgArr.length()) {
                    val v = targetAlgArr.optString(j)
                    if (v.isNotBlank()) targetAlgs.add(v)
                }
            }

            out.add(InventoryItem(
                id = id,
                label = meta.optString("label").ifBlank { a.optString("name") },
                kind = kind,
                issuer = issuer,
                rotation = rotation,
                readiness = readiness,
                purpose = meta.optString("purpose"),
                usedBy = meta.optString("usedBy"),
                impact = meta.optString("impact"),
                sourceNotes = meta.optString("sourceNotes"),
                scope = scope,
                location = a.optString("location"),
                absPath = meta.optString("absPath").ifBlank { a.optString("location") },
                connector = a.optString("connector"),
                files = files,
                absFiles = absFiles,
                count = meta.optString("count").toIntOrNull() ?: files.size.coerceAtLeast(1),
                currentAlg = a.optString("currentAlg"),
                targetAlg = targetAlg,
                targetAlgs = targetAlgs,
                retirePolicy = meta.optString("retirePolicy"),
                graceSeconds = meta.optString("graceSeconds").toLongOrNull() ?: 0L,
                tags = tags
            ))
        }
        return out
    }

    private fun inferIssuer(scope: String, connector: String): String = when {
        connector == "host-ssh" -> "OpenSSH"
        connector == "github" || scope == "broker:github" -> "GitHub"
        connector == "hetzner" || scope == "broker:hetzner" -> "Hetzner"
        connector == "cloudflare" || scope == "broker:cloudflare" -> "Cloudflare"
        connector == "gcloud" || scope == "broker:gcloud" -> "Google Cloud"
        connector == "tunnel-wireguard" -> "Tailscale"
        scope.startsWith("repo:") -> scope.removePrefix("repo:")
        else -> "Local"
    }

    fun isRsaAlg(alg: String): Boolean {
        val a = alg.lowercase()
        return a.contains("rsa") || a == "rs256" || a == "rs384" || a == "rs512" ||
            a == "ps256" || a == "ps384" || a == "ps512"
    }

    fun isPublicKeyAlg(alg: String): Boolean {
        val a = alg.lowercase()
        if (a.contains("mlkem") || a.contains("ml-kem") || a.contains("ml-dsa") || a.contains("sntrup")) return false
        return isRsaAlg(a) || a.contains("ecdsa") || a.contains("ecdh") ||
            a == "es256" || a == "es384" || a == "es512" ||
            a == "p256" || a == "p-256" || a == "p384" || a == "p-384" || a == "p521" || a == "p-521" ||
            a == "secp256r1" || a == "secp256k1" || a == "secp384r1" || a == "secp521r1" || a == "prime256v1" ||
            a.contains("ed25519") || a.contains("ed448") || a == "eddsa" ||
            a == "x25519" || a == "age-x25519" || a == "x448" || a == "dsa" || a == "ssh-dss" ||
            a.startsWith("dsa-") || a == "dh-deprecated" || a == "ec-pairing"
    }
}
