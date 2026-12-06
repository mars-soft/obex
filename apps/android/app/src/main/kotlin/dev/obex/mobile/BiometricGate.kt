package dev.obex.mobile

import android.app.Activity
import android.app.Fragment
import android.app.KeyguardManager
import android.content.Context
import android.content.Intent
import android.content.pm.PackageManager
import android.hardware.biometrics.BiometricManager
import android.hardware.biometrics.BiometricPrompt
import android.os.Build
import android.os.CancellationSignal
import android.widget.Toast

@Suppress("DEPRECATION")
class CredentialConfirmFragment : Fragment() {
    var pendingIntent: Intent? = null
    var onConfirmed: (() -> Unit)? = null

    override fun onAttach(context: Context) {
        super.onAttach(context)
        val intent = pendingIntent
        pendingIntent = null
        if (intent != null) {
            startActivityForResult(intent, REQ_CONFIRM_CREDENTIAL)
        }
    }

    override fun onActivityResult(requestCode: Int, resultCode: Int, data: Intent?) {
        super.onActivityResult(requestCode, resultCode, data)
        if (requestCode == REQ_CONFIRM_CREDENTIAL) {
            val cb = onConfirmed
            onConfirmed = null
            fragmentManager?.beginTransaction()?.remove(this)?.commitAllowingStateLoss()
            if (resultCode == Activity.RESULT_OK) {
                cb?.invoke()
            }
        }
    }

    companion object {
        private const val REQ_CONFIRM_CREDENTIAL = 49201
    }
}

object BiometricGate {
    fun isDeviceSecure(ctx: Context): Boolean {
        val kgm = ctx.getSystemService(KeyguardManager::class.java)
        if (kgm?.isDeviceSecure == true) return true
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.R) {
            val bm = ctx.getSystemService(BiometricManager::class.java)
            val allowed = BiometricManager.Authenticators.BIOMETRIC_STRONG or
                BiometricManager.Authenticators.DEVICE_CREDENTIAL
            return bm?.canAuthenticate(allowed) == BiometricManager.BIOMETRIC_SUCCESS
        }
        return false
    }

    @Suppress("DEPRECATION")
    private fun confirmDeviceCredentialApi28(
        activity: Activity,
        title: String,
        subtitle: String,
        onError: (String) -> Unit,
        onApproved: () -> Unit
    ): Boolean {
        val kgm = activity.getSystemService(KeyguardManager::class.java)
        val intent = kgm?.createConfirmDeviceCredentialIntent(title, subtitle)
        if (intent == null) {
            onError("Set a screen lock (PIN, pattern, or password) in Android Settings")
            return false
        }
        val tag = "obex_cred_confirm"
        val fm = activity.fragmentManager
        fm.findFragmentByTag(tag)?.let { fm.beginTransaction().remove(it).commitAllowingStateLoss() }
        val frag = CredentialConfirmFragment().apply {
            pendingIntent = intent
            onConfirmed = onApproved
        }
        fm.beginTransaction().add(frag, tag).commitAllowingStateLoss()
        return true
    }

    private fun promptDeviceAuth(
        activity: Activity,
        title: String,
        subtitle: String,
        onError: (String) -> Unit,
        onApproved: () -> Unit
    ): Boolean {
        val cb = object : BiometricPrompt.AuthenticationCallback() {
            override fun onAuthenticationSucceeded(result: BiometricPrompt.AuthenticationResult) {
                onApproved()
            }
            override fun onAuthenticationError(errorCode: Int, errString: CharSequence) {
                if (Build.VERSION.SDK_INT == Build.VERSION_CODES.P &&
                    (errorCode == BiometricPrompt.BIOMETRIC_ERROR_NO_BIOMETRICS ||
                        errorCode == BiometricPrompt.BIOMETRIC_ERROR_HW_NOT_PRESENT ||
                        errorCode == BiometricPrompt.BIOMETRIC_ERROR_HW_UNAVAILABLE)
                ) {
                    confirmDeviceCredentialApi28(activity, title, subtitle, onError, onApproved)
                    return
                }
                if (errorCode != BiometricPrompt.BIOMETRIC_ERROR_USER_CANCELED && errorCode != BiometricPrompt.BIOMETRIC_ERROR_CANCELED) {
                    onError(errString.toString())
                }
            }
        }
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.R) {
            val bm = activity.getSystemService(BiometricManager::class.java)
            val allowed = BiometricManager.Authenticators.BIOMETRIC_STRONG or
                BiometricManager.Authenticators.DEVICE_CREDENTIAL
            if (bm?.canAuthenticate(allowed) == BiometricManager.BIOMETRIC_SUCCESS) {
                BiometricPrompt.Builder(activity)
                    .setTitle(title)
                    .setSubtitle(subtitle)
                    .setAllowedAuthenticators(allowed)
                    .build()
                    .authenticate(CancellationSignal(), activity.mainExecutor, cb)
                return true
            }
            return false
        }
        if (!isDeviceSecure(activity)) return false
        if (Build.VERSION.SDK_INT == Build.VERSION_CODES.Q) {
            @Suppress("DEPRECATION")
            BiometricPrompt.Builder(activity)
                .setTitle(title)
                .setSubtitle(subtitle)
                .setDeviceCredentialAllowed(true)
                .build()
                .authenticate(CancellationSignal(), activity.mainExecutor, cb)
            return true
        }
        if (!activity.packageManager.hasSystemFeature(PackageManager.FEATURE_FINGERPRINT)) {
            return confirmDeviceCredentialApi28(activity, title, subtitle, onError, onApproved)
        }
        BiometricPrompt.Builder(activity)
            .setTitle(title)
            .setSubtitle(subtitle)
            .setNegativeButton("Use PIN", activity.mainExecutor) { _, _ ->
                confirmDeviceCredentialApi28(activity, title, subtitle, onError, onApproved)
            }
            .build()
            .authenticate(CancellationSignal(), activity.mainExecutor, cb)
        return true
    }

    fun confirmSwap(activity: Activity, profile: String, destructive: Boolean, onApproved: () -> Unit) {
        val profileLabel = ObexTheme.profileDisplayName(profile)
        val onAuthError: (String) -> Unit = { msg ->
            Toast.makeText(activity, msg, Toast.LENGTH_SHORT).show()
        }
        if (promptDeviceAuth(activity, "Rotate keys?", profileLabel, onAuthError, onApproved)) {
            return
        }
        ObexSheet.confirmAction(
            activity = activity,
            title = "Rotate keys?",
            subtitle = profileLabel,
            actionLabel = "Rotate",
            destructive = destructive,
            onConfirm = onApproved
        )
    }

    fun confirmLockPlaybook(
        activity: Activity,
        playbookName: String,
        onError: (String) -> Unit = {},
        onApproved: () -> Unit
    ) {
        if (!isDeviceSecure(activity)) {
            onError("Set a screen lock (PIN, pattern, or biometric) in Android Settings before locking kill-switches")
            return
        }
        if (promptDeviceAuth(activity, "Lock kill-switch on phone?", playbookName, onError, onApproved)) {
            return
        }
        onError("Device authentication unavailable — check screen lock settings")
    }

    fun confirmBreakGlass(
        activity: Activity,
        playbookName: String,
        onError: (String) -> Unit = {},
        onApproved: () -> Unit
    ) {
        if (!isDeviceSecure(activity)) {
            onError("Set a screen lock (PIN, pattern, or biometric) in Android Settings to run kill-switches")
            return
        }
        if (promptDeviceAuth(activity, "Run emergency kill-switch?", playbookName, onError, onApproved)) {
            return
        }
        onError("Device authentication unavailable — check screen lock settings")
    }

    fun authenticateForVault(
        activity: Activity,
        title: String,
        subtitle: String,
        onError: (String) -> Unit = {},
        onApproved: () -> Unit
    ) {
        if (!isDeviceSecure(activity)) {
            onError("Set a screen lock (PIN, pattern, or biometric) in Android Settings to use the break-glass token vault")
            return
        }
        if (promptDeviceAuth(activity, title, subtitle, onError, onApproved)) {
            return
        }
        onError("Device authentication unavailable — check screen lock settings")
    }
}
