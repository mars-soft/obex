package dev.obex.mobile

import android.app.Activity
import java.io.File
import java.util.concurrent.Executors

object UpdatePrompt {
    private val worker = Executors.newSingleThreadExecutor()
    private var checking = false
    private var prompted: String? = null

    fun checkOnOpen(activity: Activity, showToast: (String) -> Unit) {
        if (checking) return
        val installed = activity.packageManager.getPackageInfo(activity.packageName, 0).versionName ?: return
        val base = UpdateFeed.base(activity)
        checking = true
        worker.execute {
            val release = try {
                UpdateFetch.latest(base, installed)
            } catch (e: Exception) {
                null
            }
            activity.runOnUiThread {
                checking = false
                if (release == null || release.version == prompted) return@runOnUiThread
                if (activity.isFinishing || activity.isDestroyed) return@runOnUiThread
                prompted = release.version
                ObexSheet.confirmAction(
                    activity = activity,
                    title = "Update available",
                    subtitle = "obex ${release.version} is ready. You have $installed.\nThe app closes to install it.",
                    actionLabel = "Update",
                    destructive = false
                ) { install(activity, release, showToast) }
            }
        }
    }

    private fun install(activity: Activity, release: UpdateRelease, showToast: (String) -> Unit) {
        val fail = { msg: String ->
            activity.runOnUiThread {
                prompted = null
                showToast("Update failed: $msg")
            }
        }
        showToast("Downloading obex ${release.version}")
        UpdateInstall.onFailure = fail
        val apk = File(File(activity.cacheDir, "update").apply { mkdirs() }, "obex.apk")
        worker.execute {
            try {
                UpdateFetch.download(release, apk)
                UpdateInstall.install(activity.applicationContext, apk)
            } catch (e: Exception) {
                fail(e.message ?: "unknown error")
            }
        }
    }
}
