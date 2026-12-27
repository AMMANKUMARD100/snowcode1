package com.kavachupi.security

import android.Manifest
import android.content.Context
import android.content.pm.PackageManager
import android.hardware.display.DisplayManager
import android.os.Build
import android.provider.Settings
import android.telephony.TelephonyManager
import androidx.core.content.ContextCompat

/**
 * Optional Android integration layer for KavachUPI Module 4.
 *
 * PRIVACY & PLATFORM CONTRACT:
 * - Only checks boolean risk indicators locally on the device.
 * - Never reads or transmits raw SMS bodies, actual OTP digits, call audio, or UPI PINs.
 * - Requires explicit user consent and runtime permissions before checking sensitive states.
 * - Sends ONLY boolean threat flags to `PUT /api/v1/threats/signals` with source="android_native".
 */
data class DeviceThreatFlags(
    val onActiveCall: Boolean,
    val screenSharingActive: Boolean,
    val sideloadedAppRisk: Boolean,
    val accessibilityAbuseRisk: Boolean,
    val smsPermissionRisk: Boolean,
    val remoteControlRisk: Boolean,
    val source: String = "android_native"
)

class KavachDeviceSignals(private val context: Context) {

    private val knownRemoteControlPackages = setOf(
        "com.anydesk.anydeskandroid",
        "com.teamviewer.quicksupport.market",
        "com.teamviewer.teamviewer.market.mobile",
        "com.carriez.flutter_hbb"
    )

    fun collectConsentedFlags(): DeviceThreatFlags {
        return DeviceThreatFlags(
            onActiveCall = isCallActive(),
            screenSharingActive = isExternalDisplayOrMirroringActive(),
            sideloadedAppRisk = hasSideloadedApps(),
            accessibilityAbuseRisk = hasSuspiciousAccessibilityService(),
            smsPermissionRisk = hasUntrustedSmsPermissionApp(),
            remoteControlRisk = hasKnownRemoteControlApp()
        )
    }

    private fun isCallActive(): Boolean {
        val hasPerm = ContextCompat.checkSelfPermission(
            context, Manifest.permission.READ_PHONE_STATE
        ) == PackageManager.PERMISSION_GRANTED
        if (!hasPerm) return false
        val tm = context.getSystemService(Context.TELEPHONY_SERVICE) as TelephonyManager
        return tm.callState != TelephonyManager.CALL_STATE_IDLE
    }

    private fun isExternalDisplayOrMirroringActive(): Boolean {
        val dm = context.getSystemService(Context.DISPLAY_SERVICE) as DisplayManager
        return dm.displays.size > 1
    }

    private fun hasSideloadedApps(): Boolean {
        val pm = context.packageManager
        val trustedInstallers = setOf("com.android.vending", "com.google.android.feedback")
        return pm.getInstalledApplications(0).any { app ->
            val installer = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.R) {
                pm.getInstallSourceInfo(app.packageName).installingPackageName
            } else {
                @Suppress("DEPRECATION")
                pm.getInstallerPackageName(app.packageName)
            }
            installer != null && installer !in trustedInstallers
        }
    }

    private fun hasSuspiciousAccessibilityService(): Boolean {
        val enabled = Settings.Secure.getString(
            context.contentResolver,
            Settings.Secure.ENABLED_ACCESSIBILITY_SERVICES
        ) ?: return false
        return knownRemoteControlPackages.any { enabled.contains(it, ignoreCase = true) }
    }

    private fun hasUntrustedSmsPermissionApp(): Boolean {
        val pm = context.packageManager
        return pm.getInstalledPackages(PackageManager.GET_PERMISSIONS).any { pkg ->
            val requested = pkg.requestedPermissions ?: return@any false
            requested.contains(Manifest.permission.READ_SMS) &&
                pkg.packageName != context.packageName &&
                !pkg.packageName.startsWith("com.google.") &&
                !pkg.packageName.startsWith("com.android.")
        }
    }

    private fun hasKnownRemoteControlApp(): Boolean {
        val pm = context.packageManager
        return knownRemoteControlPackages.any { pkg ->
            try {
                pm.getPackageInfo(pkg, 0)
                true
            } catch (_: PackageManager.NameNotFoundException) {
                false
            }
        }
    }
}
