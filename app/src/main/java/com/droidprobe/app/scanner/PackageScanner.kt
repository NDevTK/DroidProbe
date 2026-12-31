package com.droidprobe.app.scanner

import android.content.pm.ApplicationInfo
import android.content.pm.PackageManager
import android.util.Log
import com.droidprobe.app.data.model.AppInfo
import java.security.MessageDigest

class PackageScanner(private val packageManager: PackageManager) {

    companion object {
        private const val TAG = "PackageScanner"
    }

    fun getInstalledApps(includeSystemApps: Boolean = false): List<AppInfo> {
        val apps = packageManager.getInstalledApplications(PackageManager.GET_META_DATA)
        return apps
            .filter { includeSystemApps || (it.flags and ApplicationInfo.FLAG_SYSTEM) == 0 }
            .map { it.toAppInfo() }
            .sortedBy { it.appName.lowercase() }
    }

    private fun ApplicationInfo.toAppInfo(): AppInfo {
        val packageInfo = packageManager.getPackageInfo(packageName, 0)
        return AppInfo(
            packageName = packageName,
            appName = packageManager.getApplicationLabel(this).toString(),
            versionName = packageInfo.versionName,
            versionCode = packageInfo.longVersionCode,
            sourceDir = sourceDir,
            splitSourceDirs = splitSourceDirs?.toList().orEmpty(),
            isSystemApp = (flags and ApplicationInfo.FLAG_SYSTEM) != 0,
            icon = try {
                packageManager.getApplicationIcon(this)
            } catch (e: Exception) {
                Log.w(TAG, "Failed to load app icon for $packageName", e)
                null
            },
            targetSdk = targetSdkVersion,
            minSdk = minSdkVersion,
            uid = uid,
            certSha1 = extractCertSha1(packageName)
        )
    }

    /**
     * Extract the SHA1 fingerprint of the app's signing certificate.
     * Used for constructing X-Goog-Spatula headers and identifying
     * the Google Cloud project context for Android API authentication.
     */
    fun extractCertSha1(pkg: String): String? {
        return try {
            val pi = packageManager.getPackageInfo(pkg, PackageManager.GET_SIGNING_CERTIFICATES)
            val signer = pi.signingInfo?.apkContentsSigners?.firstOrNull() ?: return null
            val digest = MessageDigest.getInstance("SHA-1")
            digest.digest(signer.toByteArray()).joinToString("") { "%02x".format(it) }
        } catch (e: Exception) {
            Log.w(TAG, "Failed to extract signing cert SHA-1 for $pkg", e)
            null
        }
    }
}
