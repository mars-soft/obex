package dev.obex.mobile

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test

class UpdateReleaseTest {
    private val base = UpdateReleases.GITHUB_BASE
    private val sha = "43e0223ab6159c682e6dbe1798425e70f351cd5cdc2ee1cb37aebf325011167f"

    @Test
    fun comparesVersionsByNumberNotByText() {
        assertTrue(UpdateReleases.isNewer("0.2.14", "0.2.13"))
        assertTrue(UpdateReleases.isNewer("0.10.0", "0.9.9"))
        assertTrue(UpdateReleases.isNewer("1.0.0", "0.99.99"))
        assertFalse(UpdateReleases.isNewer("0.2.13", "0.2.13"))
        assertFalse(UpdateReleases.isNewer("0.2.9", "0.2.13"))
        assertFalse(UpdateReleases.isNewer("0.2", "0.2.13"))
        assertFalse(UpdateReleases.isNewer("0.2.14", "dev"))
        assertFalse(UpdateReleases.isNewer("0.2.14-rc1", "0.2.13"))
    }

    @Test
    fun readsANewerReleaseFromTheLatestRedirect() {
        val release = UpdateReleases.fromLatestRedirect("$base/releases/tag/v0.2.14", base, "0.2.13")!!
        assertEquals("0.2.14", release.version)
        assertEquals("obex_v0.2.14_android.apk", release.apkName)
        assertEquals("$base/releases/download/v0.2.14/obex_v0.2.14_android.apk", release.apkUrl)
        assertEquals("$base/releases/download/v0.2.14/SHA256SUMS", release.sumsUrl)
    }

    @Test
    fun ignoresRedirectsThatAreNotANewerReleaseOfThisRepo() {
        assertNull(UpdateReleases.fromLatestRedirect(null, base, "0.2.13"))
        assertNull(UpdateReleases.fromLatestRedirect("$base/releases/tag/v0.2.13", base, "0.2.13"))
        assertNull(UpdateReleases.fromLatestRedirect("$base/releases/tag/v0.2.12", base, "0.2.13"))
        assertNull(UpdateReleases.fromLatestRedirect("$base/releases", base, "0.2.13"))
        assertNull(UpdateReleases.fromLatestRedirect("$base/releases/tag/v0.2.14/../../x", base, "0.2.13"))
        assertNull(UpdateReleases.fromLatestRedirect("https://github.com/other/repo/releases/tag/v9.9.9", base, "0.2.13"))
        assertNull(UpdateReleases.fromLatestRedirect("https://example.com/releases/tag/v9.9.9", base, "0.2.13"))
    }

    @Test
    fun findsOnlyTheExactApkChecksum() {
        val sums = listOf(
            "${"a".repeat(64)}  obex_v0.2.14_android.apk.sig",
            "$sha  obex_v0.2.14_android.apk",
            "${"b".repeat(64)}  obex_v0.2.14_linux_amd64.tar.gz"
        ).joinToString("\n")
        assertEquals(sha, UpdateReleases.expectedSha256(sums, "obex_v0.2.14_android.apk"))
        assertEquals(sha, UpdateReleases.expectedSha256("$sha *obex_v0.2.14_android.apk\r\n", "obex_v0.2.14_android.apk"))
        assertNull(UpdateReleases.expectedSha256(sums, "obex_v0.2.15_android.apk"))
        assertNull(UpdateReleases.expectedSha256("nothex  obex_v0.2.14_android.apk", "obex_v0.2.14_android.apk"))
        assertNull(UpdateReleases.expectedSha256("", "obex_v0.2.14_android.apk"))
    }
}
