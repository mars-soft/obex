package dev.obex.mobile

import android.app.Activity
import android.hardware.biometrics.BiometricManager
import android.hardware.biometrics.BiometricPrompt
import android.os.Build
import android.os.CancellationSignal

object BiometricGate {
    fun confirmSwap(activity: Activity, profile: String, destructive: Boolean, onApproved: () -> Unit) {
        val bm = activity.getSystemService(BiometricManager::class.java)
        val allowed = BiometricManager.Authenticators.BIOMETRIC_STRONG or
            BiometricManager.Authenticators.DEVICE_CREDENTIAL
        val canAuth = Build.VERSION.SDK_INT >= Build.VERSION_CODES.R &&
            bm.canAuthenticate(allowed) == BiometricManager.BIOMETRIC_SUCCESS
        val profileLabel = ObexTheme.profileDisplayName(profile)
        if (canAuth) {
            BiometricPrompt.Builder(activity)
                .setTitle("Rotate keys?")
                .setSubtitle(profileLabel)
                .setAllowedAuthenticators(allowed)
                .build()
                .authenticate(CancellationSignal(), activity.mainExecutor, object : BiometricPrompt.AuthenticationCallback() {
                    override fun onAuthenticationSucceeded(result: BiometricPrompt.AuthenticationResult) {
                        onApproved()
                    }
                })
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
        val bm = activity.getSystemService(BiometricManager::class.java)
        val allowed = BiometricManager.Authenticators.BIOMETRIC_STRONG or
            BiometricManager.Authenticators.DEVICE_CREDENTIAL
        val canAuth = Build.VERSION.SDK_INT >= Build.VERSION_CODES.R &&
            bm.canAuthenticate(allowed) == BiometricManager.BIOMETRIC_SUCCESS
        if (canAuth) {
            BiometricPrompt.Builder(activity)
                .setTitle("Lock kill-switch on phone?")
                .setSubtitle(playbookName)
                .setAllowedAuthenticators(allowed)
                .build()
                .authenticate(CancellationSignal(), activity.mainExecutor, object : BiometricPrompt.AuthenticationCallback() {
                    override fun onAuthenticationSucceeded(result: BiometricPrompt.AuthenticationResult) {
                        onApproved()
                    }
                    override fun onAuthenticationError(errorCode: Int, errString: CharSequence) {
                        if (errorCode != BiometricPrompt.BIOMETRIC_ERROR_USER_CANCELED && errorCode != BiometricPrompt.BIOMETRIC_ERROR_CANCELED) {
                            onError(errString.toString())
                        }
                    }
                })
            return
        }
        ObexSheet.confirmAction(
            activity = activity,
            title = "Lock kill-switch on phone?",
            subtitle = playbookName,
            actionLabel = "Lock on phone",
            destructive = false,
            onConfirm = onApproved
        )
    }

    fun confirmBreakGlass(
        activity: Activity,
        playbookName: String,
        onError: (String) -> Unit = {},
        onApproved: () -> Unit
    ) {
        val bm = activity.getSystemService(BiometricManager::class.java)
        val allowed = BiometricManager.Authenticators.BIOMETRIC_STRONG or
            BiometricManager.Authenticators.DEVICE_CREDENTIAL
        val canAuth = Build.VERSION.SDK_INT >= Build.VERSION_CODES.R &&
            bm.canAuthenticate(allowed) == BiometricManager.BIOMETRIC_SUCCESS
        if (canAuth) {
            BiometricPrompt.Builder(activity)
                .setTitle("Run emergency kill-switch?")
                .setSubtitle(playbookName)
                .setAllowedAuthenticators(allowed)
                .build()
                .authenticate(CancellationSignal(), activity.mainExecutor, object : BiometricPrompt.AuthenticationCallback() {
                    override fun onAuthenticationSucceeded(result: BiometricPrompt.AuthenticationResult) {
                        onApproved()
                    }
                    override fun onAuthenticationError(errorCode: Int, errString: CharSequence) {
                        if (errorCode != BiometricPrompt.BIOMETRIC_ERROR_USER_CANCELED && errorCode != BiometricPrompt.BIOMETRIC_ERROR_CANCELED) {
                            onError(errString.toString())
                        }
                    }
                })
            return
        }
        ObexSheet.confirmAction(
            activity = activity,
            title = "Run emergency kill-switch?",
            subtitle = playbookName,
            actionLabel = "Run kill-switch",
            destructive = true,
            onConfirm = onApproved
        )
    }

    fun authenticateForVault(
        activity: Activity,
        title: String,
        subtitle: String,
        onError: (String) -> Unit = {},
        onApproved: () -> Unit
    ) {
        val bm = activity.getSystemService(BiometricManager::class.java)
        val allowed = BiometricManager.Authenticators.BIOMETRIC_STRONG or
            BiometricManager.Authenticators.DEVICE_CREDENTIAL
        val canAuth = Build.VERSION.SDK_INT >= Build.VERSION_CODES.R &&
            bm.canAuthenticate(allowed) == BiometricManager.BIOMETRIC_SUCCESS
        if (canAuth) {
            BiometricPrompt.Builder(activity)
                .setTitle(title)
                .setSubtitle(subtitle)
                .setAllowedAuthenticators(allowed)
                .build()
                .authenticate(CancellationSignal(), activity.mainExecutor, object : BiometricPrompt.AuthenticationCallback() {
                    override fun onAuthenticationSucceeded(result: BiometricPrompt.AuthenticationResult) {
                        onApproved()
                    }
                    override fun onAuthenticationError(errorCode: Int, errString: CharSequence) {
                        if (errorCode != BiometricPrompt.BIOMETRIC_ERROR_USER_CANCELED && errorCode != BiometricPrompt.BIOMETRIC_ERROR_CANCELED) {
                            onError(errString.toString())
                        }
                    }
                })
            return
        }
        onApproved()
    }
}
