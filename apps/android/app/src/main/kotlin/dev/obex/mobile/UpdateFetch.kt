package dev.obex.mobile

import java.io.ByteArrayOutputStream
import java.io.File
import java.io.IOException
import java.io.InputStream
import java.io.OutputStream
import java.net.HttpURLConnection
import java.net.URL
import java.security.MessageDigest

object UpdateFetch {
    private const val CONNECT_MS = 5_000
    private const val READ_MS = 15_000
    private const val TOTAL_MS = 5 * 60_000L
    private const val MAX_APK_BYTES = 64L * 1024 * 1024
    private const val MAX_SUMS_BYTES = 64L * 1024

    fun latest(base: String, installed: String): UpdateRelease? {
        val conn = open("$base/releases/latest")
        conn.instanceFollowRedirects = false
        try {
            if (conn.responseCode != HttpURLConnection.HTTP_MOVED_TEMP) return null
            return UpdateReleases.fromLatestRedirect(conn.getHeaderField("Location"), base, installed)
        } finally {
            conn.disconnect()
        }
    }

    fun download(release: UpdateRelease, dest: File) {
        val sumsBytes = ByteArrayOutputStream()
        copy(release.sumsUrl, sumsBytes, MAX_SUMS_BYTES, null)
        val expected = UpdateReleases.expectedSha256(sumsBytes.toString("UTF-8"), release.apkName)
            ?: throw IOException("The release has no checksum for the app")
        val digest = MessageDigest.getInstance("SHA-256")
        try {
            dest.outputStream().use { copy(release.apkUrl, it, MAX_APK_BYTES, digest) }
            val actual = digest.digest().joinToString("") { "%02x".format(it) }
            if (actual != expected) throw IOException("The download does not match the published checksum")
        } catch (e: Exception) {
            dest.delete()
            throw e
        }
    }

    private fun open(url: String): HttpURLConnection =
        (URL(url).openConnection() as HttpURLConnection).apply {
            connectTimeout = CONNECT_MS
            readTimeout = READ_MS
            useCaches = false
            setRequestProperty("User-Agent", "obex-android")
        }

    private fun copy(url: String, out: OutputStream, maxBytes: Long, digest: MessageDigest?) {
        val deadline = System.nanoTime() + TOTAL_MS * 1_000_000
        val conn = open(url)
        try {
            if (conn.responseCode != HttpURLConnection.HTTP_OK) {
                throw IOException("The release server answered ${conn.responseCode}")
            }
            conn.inputStream.use { input -> pump(input, out, maxBytes, digest, deadline) }
        } finally {
            conn.disconnect()
        }
    }

    private fun pump(input: InputStream, out: OutputStream, maxBytes: Long, digest: MessageDigest?, deadline: Long) {
        val buf = ByteArray(64 * 1024)
        var total = 0L
        while (true) {
            val n = input.read(buf)
            if (n < 0) return
            total += n
            if (total > maxBytes) throw IOException("The download is larger than expected")
            if (System.nanoTime() > deadline) throw IOException("The download took too long")
            digest?.update(buf, 0, n)
            out.write(buf, 0, n)
        }
    }
}
