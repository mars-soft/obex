package dev.obex.mobile

data class UpdateRelease(
    val version: String,
    val apkName: String,
    val apkUrl: String,
    val sumsUrl: String
)

object UpdateReleases {
    const val GITHUB_BASE = "https://github.com/mars-soft/obex"

    private val VERSION_RE = Regex("\\d+\\.\\d+\\.\\d+")
    private val SHA256_RE = Regex("[0-9a-f]{64}")
    private val SPACES_RE = Regex("\\s+")

    fun fromLatestRedirect(location: String?, base: String, installed: String): UpdateRelease? {
        val prefix = "$base/releases/tag/v"
        if (location == null || !location.startsWith(prefix)) return null
        val version = location.removePrefix(prefix)
        if (!VERSION_RE.matches(version) || !isNewer(version, installed)) return null
        val apkName = "obex_v${version}_android.apk"
        val dir = "$base/releases/download/v$version"
        return UpdateRelease(version, apkName, "$dir/$apkName", "$dir/SHA256SUMS")
    }

    fun isNewer(candidate: String, installed: String): Boolean {
        val a = parts(candidate) ?: return false
        val b = parts(installed) ?: return false
        for (i in 0..2) {
            if (a[i] != b[i]) return a[i] > b[i]
        }
        return false
    }

    fun expectedSha256(sums: String, apkName: String): String? =
        sums.lineSequence()
            .map { it.trim().split(SPACES_RE) }
            .firstOrNull { it.size == 2 && it[1].removePrefix("*") == apkName && SHA256_RE.matches(it[0]) }
            ?.get(0)

    private fun parts(version: String): List<Int>? {
        if (!VERSION_RE.matches(version)) return null
        return version.split('.').map { it.toIntOrNull() ?: return null }
    }
}
