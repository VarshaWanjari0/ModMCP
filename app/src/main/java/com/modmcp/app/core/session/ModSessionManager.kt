package com.modmcp.app.core.session

import android.content.Context
import com.modmcp.app.core.perf.PerfConfig
import com.modmcp.app.core.sign.ApkSignerHelper
import com.modmcp.app.core.storage.WorkspaceSandbox
import com.modmcp.app.core.zip.ZipAligner
import org.json.JSONArray
import org.json.JSONObject
import java.io.File
import java.util.UUID
import java.util.concurrent.ConcurrentHashMap
import java.util.concurrent.atomic.AtomicLong
import java.util.zip.ZipEntry
import java.util.zip.ZipFile

/**
 * Isolated APK modding session manager.
 * - Imports target APK from SAF workspace into app-private `sessions/<id>/source.apk` (read-only).
 * - Stores all staged edits under `overlay/` and deletions in `removals`.
 * - Keeps `.orig` backups for modified files so every change can be inspected or reverted.
 * - Rebuilds + 16KB ZipAligns + v1/v2/v3 signs into a NEW APK inside the SAF workspace.
 */
object ModSessionManager {

    data class Session(
        val id: String,
        val workspaceRelPath: String,
        val rootDir: File,
        val sourceApk: File,
        val overlayDir: File,
        val workDir: File,
        val backupDir: File,
        val removals: MutableSet<String> = ConcurrentHashMap.newKeySet(),
        val createdAtMs: Long = System.currentTimeMillis()
    ) {
        private var cachedZip: ZipFile? = null
        private var cachedEntries: LinkedHashMap<String, ZipEntry>? = null
        private val stampGen = AtomicLong(1L)
        private val entryStamps = ConcurrentHashMap<String, Long>()
        val arscStamp = AtomicLong(1L)
        val globalStamp = AtomicLong(1L)

        @Synchronized
        private fun ensureZip(): Pair<ZipFile, LinkedHashMap<String, ZipEntry>> {
            val z = cachedZip ?: ZipFile(sourceApk).also { cachedZip = it }
            val m = cachedEntries ?: LinkedHashMap<String, ZipEntry>().apply {
                val en = z.entries()
                while (en.hasMoreElements()) {
                    val e = en.nextElement()
                    if (!e.isDirectory) put(e.name, e)
                }
                cachedEntries = this
            }
            return z to m
        }

        fun entryStamp(entryPath: String): Long {
            val clean = sanitizeEntryPath(entryPath)
            return entryStamps[clean] ?: 0L
        }

        private fun touchStamp(clean: String) {
            val next = stampGen.incrementAndGet()
            entryStamps[clean] = next
            globalStamp.incrementAndGet()
            if (clean == "resources.arsc") arscStamp.incrementAndGet()
        }

        @Synchronized
        fun closeResources() {
            runCatching { cachedZip?.close() }
            cachedZip = null
            cachedEntries = null
        }

        @Synchronized
        fun baseEntryNames(): Set<String> = ensureZip().second.keys

        @Synchronized
        fun baseEntryInfo(entryPath: String): ZipEntry? = ensureZip().second[sanitizeEntryPath(entryPath)]

        @Synchronized
        fun overlayFile(entryPath: String): File = File(overlayDir, sanitizeEntryPath(entryPath))

        @Synchronized
        fun backupFile(entryPath: String): File = File(backupDir, sanitizeEntryPath(entryPath))

        @Synchronized
        fun hasEntry(entryPath: String): Boolean {
            val clean = sanitizeEntryPath(entryPath)
            if (clean in removals) return false
            if (overlayFile(clean).exists()) return true
            return ensureZip().second.containsKey(clean)
        }

        @Synchronized
        fun readEffectiveBytes(entryPath: String): ByteArray {
            val clean = sanitizeEntryPath(entryPath)
            require(clean !in removals) { "Entry marked deleted: $clean" }
            val ov = overlayFile(clean)
            if (ov.exists()) return ov.readBytes()
            val (zf, entries) = ensureZip()
            val e = entries[clean] ?: throw IllegalArgumentException("Entry not found in APK: $clean")
            return zf.getInputStream(e).use { it.readBytes() }
        }

        /**
         * Ensures a writable extracted file exists inside `overlay/` (making a `.orig` backup on first touch)
         * and returns that overlay file for binary/ELF edits.
         */
        @Synchronized
        fun materializeWritableEntry(entryPath: String): File {
            val clean = sanitizeEntryPath(entryPath)
            removals.remove(clean)
            val ov = overlayFile(clean)
            if (!ov.exists()) {
                val (zf, entries) = ensureZip()
                val e = entries[clean] ?: throw IllegalArgumentException("Entry not found: $clean")
                val bytes = zf.getInputStream(e).use { it.readBytes() }
                val bak = backupFile(clean)
                if (!bak.exists()) {
                    bak.parentFile?.mkdirs()
                    bak.writeBytes(bytes)
                }
                ov.parentFile?.mkdirs()
                ov.writeBytes(bytes)
            }
            touchStamp(clean)
            return ov
        }

        @Synchronized
        fun stageBytes(entryPath: String, bytes: ByteArray) {
            val clean = sanitizeEntryPath(entryPath)
            removals.remove(clean)
            val ov = overlayFile(clean)
            val bak = backupFile(clean)
            if (!bak.exists()) {
                val (zf, entries) = ensureZip()
                val e = entries[clean]
                if (e != null) {
                    bak.parentFile?.mkdirs()
                    bak.writeBytes(zf.getInputStream(e).use { it.readBytes() })
                }
            }
            ov.parentFile?.mkdirs()
            ov.writeBytes(bytes)
            touchStamp(clean)
        }

        @Synchronized
        fun markRemoved(entryPath: String) {
            val clean = sanitizeEntryPath(entryPath)
            overlayFile(clean).delete()
            removals.add(clean)
            touchStamp(clean)
        }

        @Synchronized
        fun revertEntry(entryPath: String): Boolean {
            val clean = sanitizeEntryPath(entryPath)
            val removedFlag = removals.remove(clean)
            val ov = overlayFile(clean)
            val existed = ov.exists()
            if (existed) ov.delete()
            if (removedFlag || existed) touchStamp(clean)
            return removedFlag || existed
        }

        @Synchronized
        fun listStagedEntries(): Map<String, File> {
            val out = LinkedHashMap<String, File>()
            if (overlayDir.exists()) {
                val baseLen = overlayDir.absolutePath.length + 1
                overlayDir.walkTopDown().filter { it.isFile }.forEach { f ->
                    val rel = f.absolutePath.substring(baseLen).replace('\\', '/')
                    out[rel] = f
                }
            }
            return out
        }

        @Synchronized
        fun listAllEntryNames(): List<String> {
            val names = LinkedHashSet<String>(ensureZip().second.size + 16)
            for (n in ensureZip().second.keys) {
                if (n !in removals) names += n
            }
            names.addAll(listStagedEntries().keys.filter { it !in removals })
            return names.sorted()
        }

        fun toStatusJson(): JSONObject {
            val staged = listStagedEntries()
            val stagedArr = JSONArray()
            staged.forEach { (k, v) ->
                stagedArr.put(JSONObject().put("path", k).put("sizeBytes", v.length()))
            }
            val remArr = JSONArray()
            removals.sorted().forEach { remArr.put(it) }
            return JSONObject()
                .put("sessionId", id)
                .put("sourceWorkspacePath", workspaceRelPath)
                .put("sourceSizeBytes", sourceApk.length())
                .put("stagedCount", staged.size)
                .put("removedCount", removals.size)
                .put("stagedEntries", stagedArr)
                .put("removedEntries", remArr)
        }
    }

    private val sessions = ConcurrentHashMap<String, Session>()

    @Volatile
    var activeSessionId: String? = null
        private set

    fun sanitizeEntryPath(entryPath: String): String {
        val clean = entryPath.trim().replace('\\', '/').trimStart('/')
        require(clean.isNotEmpty() && !clean.contains('\u0000')) { "Invalid APK entry path" }
        require(!clean.split('/').any { it == ".." || it == "." }) { "Path traversal invalid: $entryPath" }
        return clean
    }

    fun openSession(context: Context, safRelativePath: String): Session {
        val id = "sess_" + UUID.randomUUID().toString().replace("-", "").take(10)
        val root = File(context.filesDir, "sessions/$id").apply { mkdirs() }
        val src = File(root, "source.apk")
        WorkspaceSandbox.copyFromWorkspaceToTemp(context, safRelativePath, src)

        ZipFile(src).use { zf ->
            require(zf.getEntry("AndroidManifest.xml") != null) { "Not a valid APK (missing AndroidManifest.xml)" }
        }

        val s = Session(
            id = id,
            workspaceRelPath = safRelativePath,
            rootDir = root,
            sourceApk = src,
            overlayDir = File(root, "overlay").apply { mkdirs() },
            workDir = File(root, "work").apply { mkdirs() },
            backupDir = File(root, "backup").apply { mkdirs() }
        )
        sessions[id] = s
        activeSessionId = id
        return s
    }

    fun resolveSession(sessionId: String?): Session {
        val id = sessionId?.takeIf { it.isNotBlank() } ?: activeSessionId
            ?: throw IllegalStateException("No active APK session. Call apk_open_session first.")
        return sessions[id] ?: throw IllegalArgumentException("Session not found: $id")
    }

    fun listSessions(): List<Session> = sessions.values.sortedByDescending { it.createdAtMs }

    fun setActiveSession(sessionId: String) {
        require(sessions.containsKey(sessionId)) { "Session not found: $sessionId" }
        activeSessionId = sessionId
    }

    fun closeSession(sessionId: String): Boolean {
        val s = sessions.remove(sessionId) ?: return false
        if (activeSessionId == sessionId) activeSessionId = sessions.keys.firstOrNull()
        s.closeResources()
        s.rootDir.deleteRecursively()
        return true
    }

    fun getDiffSummary(session: Session): JSONObject {
        val staged = session.listStagedEntries()
        val modified = JSONArray()
        val added = JSONArray()
        val deleted = JSONArray()
        for ((path, f) in staged.toSortedMap()) {
            val orig = session.baseEntryInfo(path)
            if (orig != null) {
                modified.put(
                    JSONObject()
                        .put("path", path)
                        .put("origSize", orig.size)
                        .put("newSize", f.length())
                        .put("deltaBytes", f.length() - orig.size)
                )
            } else {
                added.put(JSONObject().put("path", path).put("newSize", f.length()))
            }
        }
        session.removals.sorted().forEach { deleted.put(it) }
        return JSONObject()
            .put("sessionId", session.id)
            .put("sourceApk", session.workspaceRelPath)
            .put("modifiedCount", modified.length())
            .put("addedCount", added.length())
            .put("deletedCount", deleted.length())
            .put("modified", modified)
            .put("added", added)
            .put("deleted", deleted)
    }

    fun listZipEntries(session: Session, prefix: String? = null, regex: String? = null, limit: Int = 200): JSONArray {
        val staged = session.listStagedEntries()
        val re = regex?.takeIf { it.isNotBlank() }?.let { Regex(it, RegexOption.IGNORE_CASE) }
        val pfx = prefix?.trim()?.trimStart('/')?.takeIf { it.isNotBlank() }

        val entriesMap = LinkedHashMap<String, JSONObject>()
        for (n in session.baseEntryNames()) {
            if (n in session.removals) continue
            val e = session.baseEntryInfo(n) ?: continue
            entriesMap[e.name] = JSONObject()
                .put("path", e.name)
                .put("size", e.size)
                .put("compressedSize", e.compressedSize)
                .put("stored", e.method == ZipEntry.STORED)
                .put("modified", staged.containsKey(e.name))
        }
        for ((k, f) in staged) {
            if (k in session.removals) continue
            entriesMap[k] = JSONObject()
                .put("path", k)
                .put("size", f.length())
                .put("compressedSize", f.length())
                .put("stored", false)
                .put("modified", true)
        }

        val out = JSONArray()
        for (obj in entriesMap.values.sortedBy { it.getString("path") }) {
            val path = obj.getString("path")
            if (pfx != null && !path.startsWith(pfx)) continue
            if (re != null && !re.containsMatchIn(path)) continue
            out.put(obj)
            if (out.length() >= limit.coerceIn(1, 2000)) break
        }
        return out
    }

    data class BuildResult(
        val outputWorkspacePath: String,
        val outputUriString: String,
        val sizeBytes: Long,
        val elapsedMs: Long
    )

    fun buildAndSign(
        context: Context,
        session: Session,
        outputName: String? = null,
        compressNativeLibs: Boolean = true,
        onProgress: (String) -> Unit = {}
    ): BuildResult {
        val t0 = System.currentTimeMillis()
        val staged = session.listStagedEntries()
        val existingSet = session.baseEntryNames()
        val replacements = LinkedHashMap<String, File>()
        val additions = LinkedHashMap<String, File>()
        for ((path, file) in staged) {
            if (path in existingSet) replacements[path] = file else additions[path] = file
        }

        val alignedTemp = File(session.workDir, "aligned_${System.currentTimeMillis()}.apk")
        val signedTemp = File(session.workDir, "signed_${System.currentTimeMillis()}.apk")
        try {
            val perf = PerfConfig.profile(context)
            onProgress("ZipAligning (${perf.summary()})...")
            ZipAligner.rebuild(
                sourceApk = session.sourceApk,
                output = alignedTemp,
                replacements = replacements,
                additions = additions,
                removals = session.removals.toSet(),
                workers = perf.heavyWorkers,
                storeNativeLibs = !compressNativeLibs,
                storeResourcesArsc = true
            ) { done, total ->
                if (done == total || done % 100 == 0) onProgress("Packing $done/$total entries...")
            }

            onProgress("Signing with ModMCP persistent v1/v2/v3 keystore...")
            ApkSignerHelper.sign(context, alignedTemp, signedTemp)

            val srcBaseName = File(session.workspaceRelPath).nameWithoutExtension
            val requested = outputName?.trim()?.takeIf { it.isNotBlank() } ?: "modded_${srcBaseName}.apk"
            val finalName = if (requested.lowercase().endsWith(".apk")) requested else "$requested.apk"
            val doc = WorkspaceSandbox.writeNewFileFromTemp(context, signedTemp, finalName)

            val elapsed = System.currentTimeMillis() - t0
            return BuildResult(
                outputWorkspacePath = doc.name ?: finalName,
                outputUriString = doc.uri.toString(),
                sizeBytes = signedTemp.length(),
                elapsedMs = elapsed
            )
        } finally {
            alignedTemp.delete()
            signedTemp.delete()
        }
    }
}
