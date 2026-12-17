package dev.obex.mobile

import android.content.Context
import java.io.File

object UpdateFeed {
    fun base(context: Context): String {
        val override = File(context.filesDir, "update-feed")
        return if (override.isFile) override.readText().trim() else UpdateReleases.GITHUB_BASE
    }
}
