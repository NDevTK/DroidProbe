package com.droidprobe.app.interaction

import android.content.ContentResolver
import android.net.Uri
import android.provider.OpenableColumns
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext

class FileProviderAccessor(private val contentResolver: ContentResolver) {

    data class FileInfo(
        val uri: Uri,
        val name: String?,
        val size: Long?,
        val mimeType: String?,
        val isAccessible: Boolean,
        val previewText: String?,
        val error: String?
    )

    suspend fun probeUri(uri: Uri): FileInfo = withContext(Dispatchers.IO) {
        val authority = uri.authority
        if (authority.isNullOrBlank()) {
            return@withContext FileInfo(uri, null, null, null, false, null, "Missing authority")
        }

        // Check if the provider authority exists without crashing this process if the remote dies
        try {
            val client = contentResolver.acquireUnstableContentProviderClient(authority)
                ?: return@withContext FileInfo(uri, null, null, null, false, null, "Provider not found")
            client.close()
        } catch (e: Exception) {
            return@withContext FileInfo(
                uri = uri,
                name = null,
                size = null,
                mimeType = null,
                isAccessible = false,
                previewText = null,
                error = e.message ?: e.javaClass.simpleName
            )
        }

        var lastError: String? = null
        val mimeType = try {
            contentResolver.getType(uri)
        } catch (e: Exception) {
            lastError = e.message ?: e.javaClass.simpleName
            null
        }

        var name: String? = null
        var size: Long? = null
        var querySucceeded = false
        try {
            contentResolver.query(uri, null, null, null, null)?.use { cursor ->
                querySucceeded = true
                if (cursor.moveToFirst()) {
                    val nameIdx = cursor.getColumnIndex(OpenableColumns.DISPLAY_NAME)
                    if (nameIdx >= 0 && !cursor.isNull(nameIdx)) name = cursor.getString(nameIdx)
                    val sizeIdx = cursor.getColumnIndex(OpenableColumns.SIZE)
                    if (sizeIdx >= 0 && !cursor.isNull(sizeIdx)) size = cursor.getLong(sizeIdx)
                }
            }
        } catch (e: Exception) {
            lastError = e.message ?: e.javaClass.simpleName
        }

        var preview: String? = null
        var streamSucceeded = false
        try {
            contentResolver.openInputStream(uri)?.use { stream ->
                streamSucceeded = true
                val bytes = ByteArray(2048)
                val read = stream.read(bytes)
                if (read > 0) {
                    preview = String(bytes, 0, read, Charsets.UTF_8)
                }
            }
        } catch (e: Exception) {
            lastError = e.message ?: e.javaClass.simpleName
        }

        val accessible = streamSucceeded || querySucceeded
        FileInfo(
            uri = uri,
            name = name,
            size = size,
            mimeType = mimeType,
            isAccessible = accessible,
            previewText = preview,
            error = if (accessible) null else (lastError ?: "Access denied or file not found")
        )
    }
}
