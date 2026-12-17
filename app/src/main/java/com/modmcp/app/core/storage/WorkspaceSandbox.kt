package com.modmcp.app.core.storage

import android.content.Context
import android.content.Intent
import android.net.Uri
import androidx.documentfile.provider.DocumentFile
import java.io.File
import java.io.FileInputStream
import java.io.FileOutputStream

/**
 * Strict SAF (Storage Access Framework) Single-Folder Sandbox.
 *
 * ModMCP deliberately declares NO MANAGE_EXTERNAL_STORAGE / READ_EXTERNAL_STORAGE / WRITE_EXTERNAL_STORAGE.
 * The LLM / MCP server can ONLY access files inside the exact folder tree granted by the user via
 * ACTION_OPEN_DOCUMENT_TREE, and can NEVER overwrite an existing .apk or escape the tree.
 */
object WorkspaceSandbox {

    private const val PREFS = "modmcp_sandbox"
    private const val KEY_TREE_URI = "tree_uri"

    data class SafEntry(
        val relativePath: String,
        val name: String,
        val isDirectory: Boolean,
        val sizeBytes: Long,
        val lastModified: Long
    )

    fun saveAuthorizedFolder(context: Context, treeUri: Uri) {
        val flags = Intent.FLAG_GRANT_READ_URI_PERMISSION or Intent.FLAG_GRANT_WRITE_URI_PERMISSION
        runCatching {
            context.contentResolver.takePersistableUriPermission(treeUri, flags)
        }
        context.getSharedPreferences(PREFS, Context.MODE_PRIVATE)
            .edit()
            .putString(KEY_TREE_URI, treeUri.toString())
            .apply()
    }

    fun clearAuthorizedFolder(context: Context) {
        context.getSharedPreferences(PREFS, Context.MODE_PRIVATE)
            .edit()
            .remove(KEY_TREE_URI)
            .apply()
    }

    fun getAuthorizedTreeUri(context: Context): Uri? {
        val raw = context.getSharedPreferences(PREFS, Context.MODE_PRIVATE).getString(KEY_TREE_URI, null)
            ?: return null
        val uri = runCatching { Uri.parse(raw) }.getOrNull() ?: return null
        val persisted = context.contentResolver.persistedUriPermissions.any {
            it.uri == uri && it.isReadPermission && it.isWritePermission
        }
        return if (persisted) uri else null
    }

    fun getAuthorizedDisplayName(context: Context): String? {
        val uri = getAuthorizedTreeUri(context) ?: return null
        val doc = DocumentFile.fromTreeUri(context, uri) ?: return uri.lastPathSegment
        return doc.name ?: uri.lastPathSegment
    }

    fun requireRootDoc(context: Context): DocumentFile {
        val uri = getAuthorizedTreeUri(context)
            ?: throw SecurityException("No authorized workspace folder selected. Tap 'Grant Folder Access' in ModMCP first.")
        val doc = DocumentFile.fromTreeUri(context, uri)
            ?: throw SecurityException("Authorized folder is unavailable.")
        if (!doc.exists() || !doc.canRead() || !doc.canWrite()) {
            throw SecurityException("Authorized folder permission expired or read-only.")
        }
        return doc
    }

    /** Rejects any path traversal, absolute path, backslash, or NUL byte. */
    fun sanitizeRelativePath(relPath: String): List<String> {
        val trimmed = relPath.trim()
        require(!trimmed.startsWith("/") && !trimmed.contains("\\") && !trimmed.contains('\u0000')) {
            "Path must be relative inside the authorized workspace folder: $relPath"
        }
        if (trimmed.isEmpty() || trimmed == ".") return emptyList()
        val parts = trimmed.split('/').filter { it.isNotEmpty() }
        for (p in parts) {
            require(p != "." && p != "..") { "Path traversal forbidden: $relPath" }
        }
        return parts
    }

    fun listFiles(context: Context, subDir: String = "", recursive: Boolean = true, extensionFilter: String? = null): List<SafEntry> {
        val root = requireRootDoc(context)
        val parts = sanitizeRelativePath(subDir)
        var current = root
        for (p in parts) {
            current = current.findFile(p) ?: throw IllegalArgumentException("Folder not found: $subDir")
            require(current.isDirectory) { "Not a folder: $subDir" }
        }
        val out = mutableListOf<SafEntry>()
        val ext = extensionFilter?.lowercase()?.takeIf { it.isNotBlank() }

        fun walk(dir: DocumentFile, prefix: String, depth: Int) {
            if (depth > 8 || out.size >= 1000) return
            for (child in dir.listFiles()) {
                val name = child.name ?: continue
                val rel = if (prefix.isEmpty()) name else "$prefix/$name"
                if (child.isDirectory) {
                    if (ext == null) out += SafEntry(rel, name, true, 0L, child.lastModified())
                    if (recursive) walk(child, rel, depth + 1)
                } else {
                    if (ext == null || name.lowercase().endsWith(ext)) {
                        out += SafEntry(rel, name, false, child.length(), child.lastModified())
                    }
                }
            }
        }
        walk(current, parts.joinToString("/"), 0)
        return out.sortedWith(compareBy<SafEntry> { !it.isDirectory }.thenBy { it.relativePath.lowercase() })
    }

    fun findFile(context: Context, relativePath: String): DocumentFile {
        val parts = sanitizeRelativePath(relativePath)
        require(parts.isNotEmpty()) { "File path cannot be empty" }
        var cur = requireRootDoc(context)
        for (p in parts) {
            cur = cur.findFile(p) ?: throw IllegalArgumentException("File not found in workspace: $relativePath")
        }
        return cur
    }

    fun copyFromWorkspaceToTemp(context: Context, relativePath: String, destFile: File) {
        val src = findFile(context, relativePath)
        require(src.isFile) { "Not a file: $relativePath" }
        destFile.parentFile?.mkdirs()
        context.contentResolver.openInputStream(src.uri)?.use { inp ->
            FileOutputStream(destFile).use { out -> inp.copyTo(out) }
        } ?: throw IllegalStateException("Cannot open input stream for $relativePath")
    }

    fun readFileBytes(context: Context, relativePath: String, offset: Long = 0L, maxBytes: Int = 262144): ByteArray {
        val src = findFile(context, relativePath)
        require(src.isFile) { "Not a file: $relativePath" }
        val limit = maxBytes.coerceIn(1, 2 * 1024 * 1024)
        context.contentResolver.openInputStream(src.uri)?.use { inp ->
            if (offset > 0) {
                var rem = offset
                while (rem > 0) {
                    val skipped = inp.skip(rem)
                    if (skipped <= 0) break
                    rem -= skipped
                }
            }
            val buf = ByteArray(limit)
            var total = 0
            while (total < limit) {
                val n = inp.read(buf, total, limit - total)
                if (n <= 0) break
                total += n
            }
            return if (total == buf.size) buf else buf.copyOf(total)
        } ?: throw IllegalStateException("Cannot open $relativePath")
    }

    /**
     * Writes a NEW file into the authorized workspace folder.
     * Refuses to overwrite existing files (protects user's source APKs & data against LLM mistakes!).
     */
    fun writeNewFileFromTemp(context: Context, srcTempFile: File, targetRelativePath: String, mimeType: String = "application/vnd.android.package-archive"): DocumentFile {
        val parts = sanitizeRelativePath(targetRelativePath)
        require(parts.isNotEmpty()) { "Target path cannot be empty" }
        var parent = requireRootDoc(context)
        for (i in 0 until parts.size - 1) {
            val seg = parts[i]
            parent = parent.findFile(seg)?.also { require(it.isDirectory) { "$seg is not a folder" } }
                ?: parent.createDirectory(seg)
                ?: throw IllegalStateException("Failed to create folder $seg")
        }
        var name = parts.last()
        // Never overwrite an existing file in the workspace — auto-suffix if taken!
        if (parent.findFile(name) != null) {
            val dot = name.lastIndexOf('.')
            val base = if (dot > 0) name.substring(0, dot) else name
            val ext = if (dot > 0) name.substring(dot) else ""
            name = "${base}_${System.currentTimeMillis() / 1000L}$ext"
        }
        val doc = parent.createFile(mimeType, name)
            ?: throw IllegalStateException("Failed to create $name in workspace")
        context.contentResolver.openOutputStream(doc.uri, "w")?.use { out ->
            FileInputStream(srcTempFile).use { inp -> inp.copyTo(out) }
        } ?: throw IllegalStateException("Failed to write $name")
        return doc
    }
}
