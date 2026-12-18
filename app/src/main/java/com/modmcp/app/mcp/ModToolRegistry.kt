package com.modmcp.app.mcp

import android.content.Context
import android.util.Base64
import com.modmcp.app.core.arsc.ManifestArscEngine
import com.modmcp.app.core.bundle.BundleMerger
import com.modmcp.app.core.bundle.BundleMerger.toJson
import com.modmcp.app.core.dex.DexSmaliEngine
import com.modmcp.app.core.elf.ElfPatcher
import com.modmcp.app.core.native.Il2CppParser
import com.modmcp.app.core.session.ModSessionManager
import com.modmcp.app.core.sign.ApkSignerHelper
import com.modmcp.app.core.storage.WorkspaceSandbox
import com.uamt.mcp.NativeEngine
import com.uamt.mcp.R2Engine
import org.json.JSONArray
import org.json.JSONObject
import java.io.File
import java.io.RandomAccessFile
import java.util.concurrent.ConcurrentHashMap
import java.util.concurrent.CountDownLatch
import java.util.concurrent.TimeUnit

/**
 * Single 1:1 Tool Registry shared between the Android UI Tools Studio and the MCP Server.
 * Every minor feature of every engine is exposed identically to both the user UI and LLMs.
 */
object ModToolRegistry {

    data class ParamSpec(
        val name: String,
        val type: String, // string | integer | boolean | array
        val description: String,
        val required: Boolean = false,
        val defaultValue: String = ""
    )

    data class ToolDef(
        val name: String,
        val category: String,
        val description: String,
        val isWriteOp: Boolean,
        val params: List<ParamSpec>,
        val handler: (Context, JSONObject) -> Any
    ) {
        fun toMcpSchemaJson(): JSONObject {
            val props = JSONObject()
            val req = JSONArray()
            for (p in params) {
                val pObj = JSONObject().put("type", p.type).put("description", p.description)
                if (p.type == "array") pObj.put("items", JSONObject().put("type", "string"))
                props.put(p.name, pObj)
                if (p.required) req.put(p.name)
            }
            return JSONObject()
                .put("name", name)
                .put("description", "[$category] $description")
                .put(
                    "inputSchema",
                    JSONObject()
                        .put("type", "object")
                        .put("properties", props)
                        .put("required", req)
                )
        }
    }

    data class PendingApproval(
        val id: String,
        val toolName: String,
        val argsSummary: String,
        val latch: CountDownLatch = CountDownLatch(1),
        @Volatile var approved: Boolean = false
    )

    private val r2Sessions = ConcurrentHashMap<String, R2Engine.Session>()

    @Volatile
    var requireWriteApproval: Boolean = false

    @Volatile
    var onApprovalRequested: ((PendingApproval) -> Unit)? = null

    @Volatile
    var onToolExecuted: ((tool: String, fromMcp: Boolean, ok: Boolean, summary: String) -> Unit)? = null

    private fun r2Key(sessionId: String, entryPath: String) = "$sessionId::$entryPath"

    fun invalidateR2(sessionId: String, entryPath: String? = null) {
        if (entryPath == null) {
            val keys = r2Sessions.keys.filter { it.startsWith("$sessionId::") }
            for (k in keys) r2Sessions.remove(k)?.close()
        } else {
            r2Sessions.remove(r2Key(sessionId, entryPath))?.close()
        }
    }

    private fun getOrOpenR2(context: Context, session: ModSessionManager.Session, entryPath: String): R2Engine.Session {
        val clean = ModSessionManager.sanitizeEntryPath(entryPath)
        val key = r2Key(session.id, clean)
        return r2Sessions.computeIfAbsent(key) {
            val ov = session.overlayFile(clean)
            val file = if (ov.exists()) ov else {
                val out = File(session.workDir, "ro_$clean").apply { parentFile?.mkdirs() }
                if (!out.exists()) out.writeBytes(session.readEffectiveBytes(clean))
                out
            }
            R2Engine.open(context, file)
        }
    }

    val tools: List<ToolDef> by lazy { buildTools() }

    fun getTool(name: String): ToolDef? = tools.firstOrNull { it.name == name }

    fun listCategories(): List<String> = listOf("All") + tools.map { it.category }.distinct()

    fun execute(context: Context, name: String, args: JSONObject, fromMcp: Boolean): JSONObject {
        val tool = getTool(name)
            ?: return JSONObject().put("ok", false).put("error", "Unknown tool: $name")

        if (fromMcp && tool.isWriteOp && requireWriteApproval) {
            val approval = PendingApproval(
                id = "${System.currentTimeMillis()}",
                toolName = name,
                argsSummary = args.toString().take(280)
            )
            val listener = onApprovalRequested
            if (listener == null) {
                return JSONObject().put("ok", false)
                    .put("error", "Write approval is enabled, but ModMCP UI is not open to approve $name.")
            }
            listener(approval)
            val answered = approval.latch.await(60, TimeUnit.SECONDS)
            if (!answered || !approval.approved) {
                onToolExecuted?.invoke(name, true, false, "Denied or timed out")
                return JSONObject().put("ok", false).put("error", "User denied write/build operation: $name")
            }
        }

        return try {
            val res = tool.handler(context, args)
            val out = JSONObject().put("ok", true).put("tool", name).put("result", res)
            onToolExecuted?.invoke(name, fromMcp, true, res.toString().take(180))
            out
        } catch (t: Throwable) {
            val msg = t.message ?: t.javaClass.simpleName
            onToolExecuted?.invoke(name, fromMcp, false, msg.take(180))
            JSONObject().put("ok", false).put("tool", name).put("error", msg)
        }
    }

    private fun JSONObject.str(key: String, def: String = ""): String =
        if (has(key) && !isNull(key)) optString(key, def) else def

    private fun JSONObject.optStrOrNull(key: String): String? =
        if (has(key) && !isNull(key)) optString(key).takeIf { it.isNotBlank() } else null

    private fun JSONObject.optBoolOrNull(key: String): Boolean? =
        if (has(key) && !isNull(key)) optBoolean(key) else null

    private fun JSONObject.optIntOrNull(key: String): Int? =
        if (has(key) && !isNull(key)) optInt(key) else null

    private fun JSONObject.strList(key: String): List<String> {
        val arr = optJSONArray(key) ?: return emptyList()
        return List(arr.length()) { idx -> arr.optString(idx) }.filter { it.isNotBlank() }
    }

    private fun parseHexOrDecLong(raw: String): Long {
        val t = raw.trim().lowercase()
        return if (t.startsWith("0x")) java.lang.Long.parseUnsignedLong(t.removePrefix("0x"), 16)
        else t.toLong()
    }

    private fun buildTools(): List<ToolDef> = listOf(
        // ==================== 1. WORKSPACE (SAF) & SESSION ====================
        ToolDef(
            name = "workspace_list_files",
            category = "Workspace & Session",
            description = "List files/APKs inside the single user-authorized SAF workspace folder.",
            isWriteOp = false,
            params = listOf(
                ParamSpec("subDir", "string", "Optional relative subfolder inside workspace", false, ""),
                ParamSpec("extension", "string", "Filter by suffix e.g. .apk", false, ".apk"),
                ParamSpec("recursive", "boolean", "Walk subfolders", false, "true")
            )
        ) { ctx, args ->
            val files = WorkspaceSandbox.listFiles(
                ctx,
                subDir = args.str("subDir"),
                recursive = if (args.has("recursive")) args.optBoolean("recursive", true) else true,
                extensionFilter = args.optStrOrNull("extension")
            )
            JSONObject()
                .put("authorizedFolder", WorkspaceSandbox.getAuthorizedDisplayName(ctx) ?: "")
                .put("count", files.size)
                .put("files", JSONArray().apply {
                    for (f in files) {
                        put(JSONObject().put("path", f.relativePath).put("isDir", f.isDirectory).put("size", f.sizeBytes))
                    }
                })
        },
        ToolDef(
            name = "workspace_read_file",
            category = "Workspace & Session",
            description = "Read UTF-8 text or hex slice from a file inside the authorized SAF workspace.",
            isWriteOp = false,
            params = listOf(
                ParamSpec("path", "string", "Relative path inside workspace", true, ""),
                ParamSpec("offset", "integer", "Byte offset", false, "0"),
                ParamSpec("maxBytes", "integer", "Max bytes (up to 2MB)", false, "65536"),
                ParamSpec("encoding", "string", "utf8 | hex | base64", false, "utf8")
            )
        ) { ctx, args ->
            val bytes = WorkspaceSandbox.readFileBytes(ctx, args.str("path"), args.optLong("offset", 0L), args.optInt("maxBytes", 65536))
            val enc = args.str("encoding", "utf8").lowercase()
            val content = when (enc) {
                "hex" -> bytes.joinToString(" ") { "%02x".format(it) }
                "base64" -> Base64.encodeToString(bytes, Base64.NO_WRAP)
                else -> String(bytes, Charsets.UTF_8)
            }
            JSONObject().put("bytesRead", bytes.size).put("encoding", enc).put("content", content)
        },
        ToolDef(
            name = "apk_open_session",
            category = "Workspace & Session",
            description = "Open an APK from the authorized workspace into an isolated modding session (original APK untouched).",
            isWriteOp = false,
            params = listOf(
                ParamSpec("apkPath", "string", "Relative path to .apk in workspace", true, "")
            )
        ) { ctx, args ->
            val s = ModSessionManager.openSession(ctx, args.str("apkPath"))
            val manifest = runCatching { ManifestArscEngine.getManifestInfo(s) }.getOrNull()
            val dexCount = DexSmaliEngine.listDexNames(s).size
            val soFiles = s.listAllEntryNames().filter { it.startsWith("lib/") && it.endsWith(".so") }
            val hasIl2Cpp = s.hasEntry("assets/bin/Data/Managed/Metadata/global-metadata.dat")
            JSONObject()
                .put("sessionId", s.id)
                .put("sourcePath", s.workspaceRelPath)
                .put("sizeBytes", s.sourceApk.length())
                .put("dexCount", dexCount)
                .put("soCount", soFiles.size)
                .put("hasIl2CppMetadata", hasIl2Cpp)
                .put("manifest", manifest ?: JSONObject())
        },
        ToolDef(
            name = "apk_merge_bundle",
            category = "Workspace & Session",
            description = "Convert split APK bundle (.xapk, .apks, .apkm, .zip) inside authorized workspace into a single 16KB ZipAligned signed .apk and optionally open it.",
            isWriteOp = true,
            params = listOf(
                ParamSpec("bundlePath", "string", "Relative path to .xapk / .apks / .apkm / .zip in workspace", true, ""),
                ParamSpec("outputName", "string", "Optional output .apk filename", false, ""),
                ParamSpec("abiFilter", "string", "Keep ABI split: arm64-v8a | all", false, "arm64-v8a"),
                ParamSpec("compressNativeLibs", "boolean", "DEFLATE .so files in merged APK", false, "true"),
                ParamSpec("autoOpenSession", "boolean", "Open merged APK as active modding session", false, "true")
            )
        ) { ctx, args ->
            val res = BundleMerger.mergeBundleFromWorkspace(
                context = ctx,
                bundleRelPath = args.str("bundlePath"),
                outputName = args.optStrOrNull("outputName"),
                abiFilter = args.str("abiFilter", "arm64-v8a"),
                compressNativeLibs = if (args.has("compressNativeLibs")) args.optBoolean("compressNativeLibs", true) else true
            )
            val json = res.toJson()
            if (args.optBoolean("autoOpenSession", true)) {
                val s = ModSessionManager.openSession(ctx, res.outputWorkspacePath)
                json.put("sessionId", s.id)
            }
            json
        },
        ToolDef(
            name = "apk_list_sessions",
            category = "Workspace & Session",
            description = "List all open APK modding sessions and active session ID.",
            isWriteOp = false,
            params = emptyList()
        ) { _, _ ->
            val arr = JSONArray()
            ModSessionManager.listSessions().forEach { arr.put(it.toStatusJson()) }
            JSONObject().put("activeSessionId", ModSessionManager.activeSessionId ?: "").put("sessions", arr)
        },
        ToolDef(
            name = "apk_session_status",
            category = "Workspace & Session",
            description = "Inspect active/specified session metadata, staged edits, and pending deletions.",
            isWriteOp = false,
            params = listOf(ParamSpec("sessionId", "string", "Optional session ID", false, ""))
        ) { _, args ->
            ModSessionManager.resolveSession(args.optStrOrNull("sessionId")).toStatusJson()
        },
        ToolDef(
            name = "apk_revert_entry",
            category = "Workspace & Session",
            description = "Revert staged modification or deletion for a single APK entry path.",
            isWriteOp = true,
            params = listOf(
                ParamSpec("entryPath", "string", "APK entry path e.g. classes.dex or AndroidManifest.xml", true, ""),
                ParamSpec("sessionId", "string", "Optional session ID", false, "")
            )
        ) { _, args ->
            val s = ModSessionManager.resolveSession(args.optStrOrNull("sessionId"))
            val path = ModSessionManager.sanitizeEntryPath(args.str("entryPath"))
            invalidateR2(s.id, path)
            val reverted = s.revertEntry(path)
            JSONObject().put("reverted", reverted).put("entryPath", path)
        },
        ToolDef(
            name = "apk_build_and_sign",
            category = "Workspace & Session",
            description = "Rebuild staged edits with fast 16KB ZipAlign + v1/v2/v3 apksig signing into a NEW APK in the workspace.",
            isWriteOp = true,
            params = listOf(
                ParamSpec("outputName", "string", "Output filename inside workspace (never overwrites source)", false, ""),
                ParamSpec("compressNativeLibs", "boolean", "DEFLATE .so files for compact APK size", false, "true"),
                ParamSpec("sessionId", "string", "Optional session ID", false, "")
            )
        ) { ctx, args ->
            val s = ModSessionManager.resolveSession(args.optStrOrNull("sessionId"))
            val res = ModSessionManager.buildAndSign(
                ctx, s,
                outputName = args.optStrOrNull("outputName"),
                compressNativeLibs = if (args.has("compressNativeLibs")) args.optBoolean("compressNativeLibs", true) else true
            )
            JSONObject()
                .put("outputWorkspacePath", res.outputWorkspacePath)
                .put("outputUri", res.outputUriString)
                .put("sizeBytes", res.sizeBytes)
                .put("elapsedMs", res.elapsedMs)
        },
        ToolDef(
            name = "apk_quick_audit",
            category = "Workspace & Session",
            description = "Fast parallel scan of APK frameworks/protections (IL2CPP, Unity, Flutter, PairIP), URLs, billing classes, signature checks, and JNI native bindings.",
            isWriteOp = false,
            params = listOf(ParamSpec("sessionId", "string", "Optional session ID", false, ""))
        ) { _, args ->
            val s = ModSessionManager.resolveSession(args.optStrOrNull("sessionId"))
            val manifest = ManifestArscEngine.getManifestInfo(s)
            DexSmaliEngine.quickAuditDex(s).put("manifestSummary", manifest)
        },
        ToolDef(
            name = "apk_diff_session",
            category = "Workspace & Session",
            description = "Preview all staged modified, added, and deleted entries in the current session with exact size deltas before building.",
            isWriteOp = false,
            params = listOf(ParamSpec("sessionId", "string", "Optional session ID", false, ""))
        ) { _, args ->
            val s = ModSessionManager.resolveSession(args.optStrOrNull("sessionId"))
            ModSessionManager.getDiffSummary(s)
        },
        ToolDef(
            name = "apk_verify_signature",
            category = "Workspace & Session",
            description = "Verify V1/V2/V3 APK signatures, signer SHA-256 certificates, min/targetSdk, and 4B/16KB ZIP alignment on a workspace APK (or active session source).",
            isWriteOp = false,
            params = listOf(
                ParamSpec("apkPath", "string", "Workspace-relative APK path (e.g. modded_app.apk); blank = current session source", false, ""),
                ParamSpec("sessionId", "string", "Optional session ID", false, "")
            )
        ) { ctx, args ->
            val p = args.optStrOrNull("apkPath")
            if (p != null) {
                val tmp = File(ctx.cacheDir, "verify_${System.currentTimeMillis()}.apk")
                try {
                    WorkspaceSandbox.copyFromWorkspaceToTemp(ctx, p, tmp)
                    ApkSignerHelper.verifyApk(tmp).put("workspacePath", p)
                } finally {
                    tmp.delete()
                }
            } else {
                val s = ModSessionManager.resolveSession(args.optStrOrNull("sessionId"))
                ApkSignerHelper.verifyApk(s.sourceApk).put("workspacePath", s.workspaceRelPath)
            }
        },

        // ==================== 2. ZIP / ASSETS / RAW ENTRIES ====================
        ToolDef(
            name = "apk_list_entries",
            category = "Assets & ZIP",
            description = "List/search all entries inside the APK (assets/, res/, lib/, META-INF/, classes*.dex).",
            isWriteOp = false,
            params = listOf(
                ParamSpec("prefix", "string", "Path prefix e.g. assets/ or lib/arm64-v8a/", false, ""),
                ParamSpec("regex", "string", "Optional regex filter", false, ""),
                ParamSpec("limit", "integer", "Max entries", false, "200"),
                ParamSpec("sessionId", "string", "Optional session ID", false, "")
            )
        ) { _, args ->
            val s = ModSessionManager.resolveSession(args.optStrOrNull("sessionId"))
            val arr = ModSessionManager.listZipEntries(s, args.optStrOrNull("prefix"), args.optStrOrNull("regex"), args.optInt("limit", 200))
            JSONObject().put("count", arr.length()).put("entries", arr)
        },
        ToolDef(
            name = "apk_read_entry",
            category = "Assets & ZIP",
            description = "Read any APK entry (assets, configs, JSON, txt, raw files) as UTF-8, hex, or base64 with pagination.",
            isWriteOp = false,
            params = listOf(
                ParamSpec("entryPath", "string", "APK entry path e.g. assets/config.json", true, ""),
                ParamSpec("offset", "integer", "Byte offset", false, "0"),
                ParamSpec("maxBytes", "integer", "Max bytes", false, "65536"),
                ParamSpec("encoding", "string", "utf8 | hex | base64", false, "utf8"),
                ParamSpec("sessionId", "string", "Optional session ID", false, "")
            )
        ) { _, args ->
            val s = ModSessionManager.resolveSession(args.optStrOrNull("sessionId"))
            val bytes = s.readEffectiveBytes(args.str("entryPath"))
            val off = args.optInt("offset", 0).coerceIn(0, bytes.size)
            val end = (off + args.optInt("maxBytes", 65536).coerceIn(1, 2 * 1024 * 1024)).coerceAtMost(bytes.size)
            val slice = bytes.copyOfRange(off, end)
            val enc = args.str("encoding", "utf8").lowercase()
            val content = when (enc) {
                "hex" -> slice.joinToString(" ") { "%02x".format(it) }
                "base64" -> Base64.encodeToString(slice, Base64.NO_WRAP)
                else -> String(slice, Charsets.UTF_8)
            }
            JSONObject().put("totalSize", bytes.size).put("offset", off).put("returnedBytes", slice.size).put("encoding", enc).put("content", content)
        },
        ToolDef(
            name = "apk_write_entry",
            category = "Assets & ZIP",
            description = "Add or replace any file/asset/raw resource inside the APK from UTF-8 text or base64.",
            isWriteOp = true,
            params = listOf(
                ParamSpec("entryPath", "string", "Target APK entry path e.g. assets/mod.json", true, ""),
                ParamSpec("content", "string", "File payload (UTF-8 text or base64)", true, ""),
                ParamSpec("encoding", "string", "utf8 | base64 | hex", false, "utf8"),
                ParamSpec("sessionId", "string", "Optional session ID", false, "")
            )
        ) { _, args ->
            val s = ModSessionManager.resolveSession(args.optStrOrNull("sessionId"))
            val path = ModSessionManager.sanitizeEntryPath(args.str("entryPath"))
            val raw = args.str("content")
            val bytes = when (args.str("encoding", "utf8").lowercase()) {
                "base64" -> Base64.decode(raw, Base64.DEFAULT)
                "hex" -> decodeHex(raw)
                else -> raw.toByteArray(Charsets.UTF_8)
            }
            invalidateR2(s.id, path)
            s.stageBytes(path, bytes)
            JSONObject().put("entryPath", path).put("sizeBytes", bytes.size)
        },
        ToolDef(
            name = "apk_import_from_workspace",
            category = "Assets & ZIP",
            description = "Import a binary or large file (icon, custom .so, font, data) directly from the authorized SAF workspace into an APK entry without Base64.",
            isWriteOp = true,
            params = listOf(
                ParamSpec("workspacePath", "string", "Source relative path inside authorized workspace", true, ""),
                ParamSpec("entryPath", "string", "Destination path inside APK e.g. lib/arm64-v8a/libmod.so", true, ""),
                ParamSpec("sessionId", "string", "Optional session ID", false, "")
            )
        ) { ctx, args ->
            val s = ModSessionManager.resolveSession(args.optStrOrNull("sessionId"))
            val entryPath = ModSessionManager.sanitizeEntryPath(args.str("entryPath"))
            val tmp = File(s.workDir, "import_${System.currentTimeMillis()}").apply { parentFile?.mkdirs() }
            try {
                WorkspaceSandbox.copyFromWorkspaceToTemp(ctx, args.str("workspacePath"), tmp)
                val bytes = tmp.readBytes()
                invalidateR2(s.id, entryPath)
                s.stageBytes(entryPath, bytes)
                JSONObject().put("entryPath", entryPath).put("sizeBytes", bytes.size)
            } finally {
                tmp.delete()
            }
        },
        ToolDef(
            name = "apk_delete_entry",
            category = "Assets & ZIP",
            description = "Delete an entry from the output APK (cannot delete AndroidManifest.xml).",
            isWriteOp = true,
            params = listOf(
                ParamSpec("entryPath", "string", "APK entry path to remove", true, ""),
                ParamSpec("sessionId", "string", "Optional session ID", false, "")
            )
        ) { _, args ->
            val s = ModSessionManager.resolveSession(args.optStrOrNull("sessionId"))
            val path = ModSessionManager.sanitizeEntryPath(args.str("entryPath"))
            require(path != "AndroidManifest.xml") { "Cannot delete AndroidManifest.xml" }
            invalidateR2(s.id, path)
            s.markRemoved(path)
            JSONObject().put("deleted", path)
        },

        // ==================== 3. MANIFEST & BINARY XML ====================
        ToolDef(
            name = "manifest_get_info",
            category = "Manifest & XML",
            description = "Parse AndroidManifest.xml metadata: package, version, flags, application class, permissions, components.",
            isWriteOp = false,
            params = listOf(ParamSpec("sessionId", "string", "Optional session ID", false, ""))
        ) { _, args ->
            ManifestArscEngine.getManifestInfo(ModSessionManager.resolveSession(args.optStrOrNull("sessionId")))
        },
        ToolDef(
            name = "manifest_get_xml",
            category = "Manifest & XML",
            description = "Decode binary AndroidManifest.xml into full human-readable XML text.",
            isWriteOp = false,
            params = listOf(ParamSpec("sessionId", "string", "Optional session ID", false, ""))
        ) { _, args ->
            val xml = ManifestArscEngine.decodeXml(ModSessionManager.resolveSession(args.optStrOrNull("sessionId")), "AndroidManifest.xml")
            JSONObject().put("path", "AndroidManifest.xml").put("xml", xml)
        },
        ToolDef(
            name = "manifest_set_xml",
            category = "Manifest & XML",
            description = "Compile edited AndroidManifest.xml text back to binary AXML (via ARSCLib, no aapt2) and stage it.",
            isWriteOp = true,
            params = listOf(
                ParamSpec("xml", "string", "Full modified AndroidManifest.xml text", true, ""),
                ParamSpec("sessionId", "string", "Optional session ID", false, "")
            )
        ) { _, args ->
            val s = ModSessionManager.resolveSession(args.optStrOrNull("sessionId"))
            val size = ManifestArscEngine.encodeXml(s, "AndroidManifest.xml", args.str("xml"))
            JSONObject().put("path", "AndroidManifest.xml").put("compiledBytes", size)
        },
        ToolDef(
            name = "manifest_patch_flags",
            category = "Manifest & XML",
            description = "Edit manifest flags/attributes & permissions in one step (debuggable, allowBackup, cleartext, extractNativeLibs, pkg, version, permissions, components).",
            isWriteOp = true,
            params = listOf(
                ParamSpec("packageName", "string", "New package name", false, ""),
                ParamSpec("versionCode", "integer", "New versionCode", false, ""),
                ParamSpec("versionName", "string", "New versionName", false, ""),
                ParamSpec("applicationName", "string", "android:name on <application>", false, ""),
                ParamSpec("debuggable", "boolean", "android:debuggable", false, ""),
                ParamSpec("allowBackup", "boolean", "android:allowBackup", false, ""),
                ParamSpec("usesCleartextTraffic", "boolean", "android:usesCleartextTraffic", false, ""),
                ParamSpec("extractNativeLibs", "boolean", "android:extractNativeLibs", false, ""),
                ParamSpec("addPermissions", "array", "Permissions to add", false, "[]"),
                ParamSpec("removePermissions", "array", "Permissions to remove", false, "[]"),
                ParamSpec("removeComponents", "array", "Activity/service/receiver/provider names to remove", false, "[]"),
                ParamSpec("sessionId", "string", "Optional session ID", false, "")
            )
        ) { _, args ->
            val s = ModSessionManager.resolveSession(args.optStrOrNull("sessionId"))
            ManifestArscEngine.patchManifestFlags(
                session = s,
                packageName = args.optStrOrNull("packageName"),
                versionCode = args.optIntOrNull("versionCode"),
                versionName = args.optStrOrNull("versionName"),
                applicationName = args.optStrOrNull("applicationName"),
                debuggable = args.optBoolOrNull("debuggable"),
                allowBackup = args.optBoolOrNull("allowBackup"),
                usesCleartextTraffic = args.optBoolOrNull("usesCleartextTraffic"),
                extractNativeLibs = args.optBoolOrNull("extractNativeLibs"),
                addPermissions = args.strList("addPermissions"),
                removePermissions = args.strList("removePermissions"),
                removeComponentNames = args.strList("removeComponents")
            )
        },
        ToolDef(
            name = "xml_decode",
            category = "Manifest & XML",
            description = "Decode ANY binary XML inside the APK (res/layout/*.xml, res/xml/*.xml, res/menu/*.xml) to XML text.",
            isWriteOp = false,
            params = listOf(
                ParamSpec("entryPath", "string", "e.g. res/layout/activity_main.xml", true, "res/layout/activity_main.xml"),
                ParamSpec("sessionId", "string", "Optional session ID", false, "")
            )
        ) { _, args ->
            val path = args.str("entryPath")
            val xml = ManifestArscEngine.decodeXml(ModSessionManager.resolveSession(args.optStrOrNull("sessionId")), path)
            JSONObject().put("path", path).put("xml", xml)
        },
        ToolDef(
            name = "xml_encode",
            category = "Manifest & XML",
            description = "Compile plain XML text back to binary XML (resolving @string, android: attr IDs via ARSCLib) and stage it.",
            isWriteOp = true,
            params = listOf(
                ParamSpec("entryPath", "string", "Target XML path in APK e.g. res/layout/activity_main.xml", true, ""),
                ParamSpec("xml", "string", "Edited XML document text", true, ""),
                ParamSpec("sessionId", "string", "Optional session ID", false, "")
            )
        ) { _, args ->
            val s = ModSessionManager.resolveSession(args.optStrOrNull("sessionId"))
            val path = args.str("entryPath")
            val size = ManifestArscEngine.encodeXml(s, path, args.str("xml"))
            JSONObject().put("path", path).put("compiledBytes", size)
        },
        ToolDef(
            name = "xml_patch",
            category = "Manifest & XML",
            description = "Surgical search-and-replace inside any binary XML (AndroidManifest.xml or res/**/*.xml) and recompile.",
            isWriteOp = true,
            params = listOf(
                ParamSpec("entryPath", "string", "APK XML path e.g. AndroidManifest.xml or res/layout/main.xml", true, "AndroidManifest.xml"),
                ParamSpec("findText", "string", "Exact XML snippet to find", true, ""),
                ParamSpec("replaceText", "string", "Replacement XML snippet", true, ""),
                ParamSpec("replaceAll", "boolean", "Replace all matches", false, "false"),
                ParamSpec("sessionId", "string", "Optional session ID", false, "")
            )
        ) { _, args ->
            ManifestArscEngine.patchXml(
                ModSessionManager.resolveSession(args.optStrOrNull("sessionId")),
                args.str("entryPath"), args.str("findText"), args.str("replaceText"),
                args.optBoolean("replaceAll", false)
            )
        },

        // ==================== 4. RESOURCES.ARSC ====================
        ToolDef(
            name = "arsc_list_resources",
            category = "Resources (ARSC)",
            description = "Search/list resources inside resources.arsc by type (string/bool/color/integer/id), name, or hex ID.",
            isWriteOp = false,
            params = listOf(
                ParamSpec("type", "string", "Resource type e.g. string, bool, color, integer", false, ""),
                ParamSpec("nameFilter", "string", "Substring match on resource name", false, ""),
                ParamSpec("idHex", "string", "Exact hex ID e.g. 0x7f0e0012", false, ""),
                ParamSpec("limit", "integer", "Max items", false, "100"),
                ParamSpec("offset", "integer", "Pagination offset", false, "0"),
                ParamSpec("sessionId", "string", "Optional session ID", false, "")
            )
        ) { _, args ->
            ManifestArscEngine.listResources(
                ModSessionManager.resolveSession(args.optStrOrNull("sessionId")),
                args.optStrOrNull("type"), args.optStrOrNull("nameFilter"), args.optStrOrNull("idHex"),
                args.optInt("limit", 100), args.optInt("offset", 0)
            )
        },
        ToolDef(
            name = "arsc_get_resource",
            category = "Resources (ARSC)",
            description = "Inspect all qualifier values of a specific resource entry in resources.arsc.",
            isWriteOp = false,
            params = listOf(
                ParamSpec("type", "string", "Resource type e.g. string", false, ""),
                ParamSpec("name", "string", "Exact resource name e.g. app_name", false, ""),
                ParamSpec("idHex", "string", "Or hex ID e.g. 0x7f0e0001", false, ""),
                ParamSpec("sessionId", "string", "Optional session ID", false, "")
            )
        ) { _, args ->
            ManifestArscEngine.getResource(
                ModSessionManager.resolveSession(args.optStrOrNull("sessionId")),
                args.optStrOrNull("type"), args.optStrOrNull("name"), args.optStrOrNull("idHex")
            )
        },
        ToolDef(
            name = "arsc_set_resource",
            category = "Resources (ARSC)",
            description = "Modify or create a resource value inside resources.arsc (strings, booleans, colors #RRGGBB, integers, references).",
            isWriteOp = true,
            params = listOf(
                ParamSpec("type", "string", "Resource type e.g. string, bool, integer, color", true, "string"),
                ParamSpec("name", "string", "Resource name e.g. app_name", true, "app_name"),
                ParamSpec("value", "string", "New value e.g. My Mod App, true, #FF00AA, 999", true, ""),
                ParamSpec("valueKind", "string", "auto | string | bool | int | ref", false, "auto"),
                ParamSpec("qualifier", "string", "Config qualifier e.g. '' or -v21 or -es", false, ""),
                ParamSpec("sessionId", "string", "Optional session ID", false, "")
            )
        ) { _, args ->
            ManifestArscEngine.setResource(
                ModSessionManager.resolveSession(args.optStrOrNull("sessionId")),
                args.str("type"), args.str("name"), args.str("value"),
                args.str("valueKind", "auto"), args.str("qualifier", "")
            )
        },
        ToolDef(
            name = "arsc_resolve_id",
            category = "Resources (ARSC)",
            description = "Resolve any hex resource ID (0x7f0a0123 / decimal) or @type/name directly between DEX code IDs and ARSC values.",
            isWriteOp = false,
            params = listOf(
                ParamSpec("query", "string", "Hex ID e.g. 0x7f080050 or name e.g. @string/app_name", true, ""),
                ParamSpec("sessionId", "string", "Optional session ID", false, "")
            )
        ) { _, args ->
            ManifestArscEngine.resolveResourceId(
                ModSessionManager.resolveSession(args.optStrOrNull("sessionId")),
                args.str("query")
            )
        },

        // ==================== 5. DEX & SMALI ====================
        ToolDef(
            name = "dex_list_files",
            category = "DEX & Smali",
            description = "List all classes*.dex files inside the APK with sizes and class counts.",
            isWriteOp = false,
            params = listOf(ParamSpec("sessionId", "string", "Optional session ID", false, ""))
        ) { _, args ->
            val arr = DexSmaliEngine.listDexFiles(ModSessionManager.resolveSession(args.optStrOrNull("sessionId")))
            JSONObject().put("dexFiles", arr)
        },
        ToolDef(
            name = "dex_list_classes",
            category = "DEX & Smali",
            description = "List/filter DEX classes with pagination (accepts optional dexName & substring filter).",
            isWriteOp = false,
            params = listOf(
                ParamSpec("filter", "string", "Class descriptor/package filter", false, ""),
                ParamSpec("dexName", "string", "Specific classes*.dex (optional)", false, ""),
                ParamSpec("limit", "integer", "Max results", false, "150"),
                ParamSpec("offset", "integer", "Offset", false, "0"),
                ParamSpec("sessionId", "string", "Optional session ID", false, "")
            )
        ) { _, args ->
            DexSmaliEngine.listClasses(
                ModSessionManager.resolveSession(args.optStrOrNull("sessionId")),
                args.optStrOrNull("dexName"), args.optStrOrNull("filter"),
                args.optInt("limit", 150), args.optInt("offset", 0)
            )
        },
        ToolDef(
            name = "dex_search",
            category = "DEX & Smali",
            description = "Search classes, methods, fields, or string constants (const-string) across all DEX files.",
            isWriteOp = false,
            params = listOf(
                ParamSpec("query", "string", "Search substring", true, ""),
                ParamSpec("scope", "string", "all | classes | methods | fields | strings", false, "all"),
                ParamSpec("dexName", "string", "Optional specific classes*.dex", false, ""),
                ParamSpec("limit", "integer", "Max hits", false, "80"),
                ParamSpec("sessionId", "string", "Optional session ID", false, "")
            )
        ) { _, args ->
            DexSmaliEngine.searchDex(
                ModSessionManager.resolveSession(args.optStrOrNull("sessionId")),
                args.str("query"), args.str("scope", "all"),
                args.optStrOrNull("dexName"), args.optInt("limit", 80)
            )
        },
        ToolDef(
            name = "dex_decompile_class",
            category = "DEX & Smali",
            description = "Decompile any single Java/Kotlin class to editable Smali source via baksmali.",
            isWriteOp = false,
            params = listOf(
                ParamSpec("className", "string", "e.g. com.example.MainActivity or Lcom/example/MainActivity;", true, ""),
                ParamSpec("dexName", "string", "Optional specific DEX", false, ""),
                ParamSpec("sessionId", "string", "Optional session ID", false, "")
            )
        ) { _, args ->
            DexSmaliEngine.decompileClass(
                ModSessionManager.resolveSession(args.optStrOrNull("sessionId")),
                args.str("className"), args.optStrOrNull("dexName")
            )
        },
        ToolDef(
            name = "dex_patch_smali",
            category = "DEX & Smali",
            description = "Surgical search-and-replace inside a class's Smali source and recompile back into its DEX (avoids re-sending huge classes).",
            isWriteOp = true,
            params = listOf(
                ParamSpec("className", "string", "Target class e.g. com.example.VipChecker", true, ""),
                ParamSpec("findText", "string", "Exact Smali snippet to match", true, ""),
                ParamSpec("replaceText", "string", "Replacement Smali lines", true, ""),
                ParamSpec("replaceAll", "boolean", "Replace all occurrences", false, "false"),
                ParamSpec("dexName", "string", "Optional specific DEX", false, ""),
                ParamSpec("sessionId", "string", "Optional session ID", false, "")
            )
        ) { _, args ->
            DexSmaliEngine.patchSmali(
                ModSessionManager.resolveSession(args.optStrOrNull("sessionId")),
                args.str("className"), args.str("findText"), args.str("replaceText"),
                args.optBoolean("replaceAll", false), args.optStrOrNull("dexName")
            )
        },
        ToolDef(
            name = "dex_find_xrefs",
            category = "DEX & Smali",
            description = "Find all callers (invoke-*) of a method or readers/writers (iget/iput/sget/sput) of a field across all DEX files.",
            isWriteOp = false,
            params = listOf(
                ParamSpec("target", "string", "Method or field substring e.g. isPremium or Vip;->check", true, ""),
                ParamSpec("kind", "string", "all | method | field", false, "all"),
                ParamSpec("dexName", "string", "Optional specific classes*.dex", false, ""),
                ParamSpec("limit", "integer", "Max hits", false, "100"),
                ParamSpec("sessionId", "string", "Optional session ID", false, "")
            )
        ) { _, args ->
            DexSmaliEngine.findXrefs(
                ModSessionManager.resolveSession(args.optStrOrNull("sessionId")),
                args.str("target"), args.str("kind", "all"),
                args.optStrOrNull("dexName"), args.optInt("limit", 100)
            )
        },
        ToolDef(
            name = "dex_compile_smali",
            category = "DEX & Smali",
            description = "Compile modified or brand-new Smali source code back into target DEX (or 'new' for next classesN.dex).",
            isWriteOp = true,
            params = listOf(
                ParamSpec("smali", "string", "Full .smali class source", true, ""),
                ParamSpec("targetDex", "string", "auto (blank) | classes.dex | classes2.dex | new", false, ""),
                ParamSpec("sessionId", "string", "Optional session ID", false, "")
            )
        ) { _, args ->
            DexSmaliEngine.compileSmali(
                ModSessionManager.resolveSession(args.optStrOrNull("sessionId")),
                args.str("smali"), args.optStrOrNull("targetDex")
            )
        },
        ToolDef(
            name = "dex_delete_class",
            category = "DEX & Smali",
            description = "Remove a class definition from its DEX file.",
            isWriteOp = true,
            params = listOf(
                ParamSpec("className", "string", "Class name or descriptor", true, ""),
                ParamSpec("dexName", "string", "Optional specific DEX", false, ""),
                ParamSpec("sessionId", "string", "Optional session ID", false, "")
            )
        ) { _, args ->
            DexSmaliEngine.deleteClass(
                ModSessionManager.resolveSession(args.optStrOrNull("sessionId")),
                args.str("className"), args.optStrOrNull("dexName")
            )
        },
        ToolDef(
            name = "dex_inject_static_hook",
            category = "DEX & Smali",
            description = "Inject `invoke-static {}, LhookClass;->hookMethod()V` at entry of a target DEX method.",
            isWriteOp = true,
            params = listOf(
                ParamSpec("targetClass", "string", "Target class e.g. com.example.MainActivity", true, ""),
                ParamSpec("targetMethod", "string", "Target method name e.g. onCreate or <clinit>", true, "onCreate"),
                ParamSpec("hookClass", "string", "Hook class containing static zero-arg method", true, ""),
                ParamSpec("hookMethod", "string", "Static zero-arg method name", true, "init"),
                ParamSpec("dexName", "string", "Optional specific DEX", false, ""),
                ParamSpec("sessionId", "string", "Optional session ID", false, "")
            )
        ) { _, args ->
            DexSmaliEngine.injectStaticHook(
                ModSessionManager.resolveSession(args.optStrOrNull("sessionId")),
                args.str("targetClass"), args.str("targetMethod"),
                args.str("hookClass"), args.str("hookMethod"), args.optStrOrNull("dexName")
            )
        },
        ToolDef(
            name = "dex_decompile_java",
            category = "DEX & Smali",
            description = "Low-RAM JADX Java decompiler for 1 to 4 classes at a time (isolated mini-DEX so phone RAM stays tiny).",
            isWriteOp = false,
            params = listOf(
                ParamSpec("className", "string", "Single class or comma-separated (up to 4) e.g. com.example.MainActivity", false, ""),
                ParamSpec("classNames", "array", "Optional JSON array of 1-4 class names", false, "[]"),
                ParamSpec("dexName", "string", "Optional specific DEX to check first", false, ""),
                ParamSpec("sessionId", "string", "Optional session ID", false, "")
            )
        ) { _, args ->
            val list = LinkedHashSet<String>()
            args.strList("classNames").forEach { list += it }
            args.optStrOrNull("className")?.split(',')?.map { it.trim() }?.filter { it.isNotEmpty() }?.forEach { list += it }
            DexSmaliEngine.decompileJava(
                ModSessionManager.resolveSession(args.optStrOrNull("sessionId")),
                list.toList(),
                args.optStrOrNull("dexName")
            )
        },
        ToolDef(
            name = "dex_list_methods",
            category = "DEX & Smali",
            description = "List all fields and method signatures (with access flags & instruction counts) of a DEX class without dumping huge Smali.",
            isWriteOp = false,
            params = listOf(
                ParamSpec("className", "string", "Class e.g. com.example.MainActivity", true, ""),
                ParamSpec("dexName", "string", "Optional specific DEX", false, ""),
                ParamSpec("sessionId", "string", "Optional session ID", false, "")
            )
        ) { _, args ->
            DexSmaliEngine.listClassMembers(
                ModSessionManager.resolveSession(args.optStrOrNull("sessionId")),
                args.str("className"), args.optStrOrNull("dexName")
            )
        },
        ToolDef(
            name = "dex_patch_method_return",
            category = "DEX & Smali",
            description = "1-click bytecode patcher: replace any DEX method body to safely return void, bool, int, long, null, or string.",
            isWriteOp = true,
            params = listOf(
                ParamSpec("targetClass", "string", "Target class e.g. com.example.LicenseCheck", true, ""),
                ParamSpec("targetMethod", "string", "Method name or full sig e.g. isPremium or isPremium()Z", true, ""),
                ParamSpec("returnKind", "string", "void | bool | int | long | null | string", true, "bool"),
                ParamSpec("value", "string", "Return value e.g. true, 999999, VIP", false, "true"),
                ParamSpec("dexName", "string", "Optional specific DEX", false, ""),
                ParamSpec("sessionId", "string", "Optional session ID", false, "")
            )
        ) { _, args ->
            DexSmaliEngine.patchMethodReturn(
                ModSessionManager.resolveSession(args.optStrOrNull("sessionId")),
                args.str("targetClass"), args.str("targetMethod"),
                args.str("returnKind"), args.str("value", ""), args.optStrOrNull("dexName")
            )
        },

        // ==================== 6. NATIVE .SO, ELF, CAPSTONE/KEYSTONE, IL2CPP ====================
        ToolDef(
            name = "so_list_libs",
            category = "Native .so & IL2CPP",
            description = "List all native .so libraries inside the APK (with ABI, size, and modified status).",
            isWriteOp = false,
            params = listOf(ParamSpec("sessionId", "string", "Optional session ID", false, ""))
        ) { _, args ->
            val s = ModSessionManager.resolveSession(args.optStrOrNull("sessionId"))
            val entries = ModSessionManager.listZipEntries(s, prefix = "lib/", regex = "\\.so$", limit = 500)
            JSONObject().put("nativeLibs", entries).put("asmEngineAvailable", NativeEngine.isAvailable()).put("r2EngineAvailable", R2Engine.isAvailable())
        },
        ToolDef(
            name = "so_elf_info",
            category = "Native .so & IL2CPP",
            description = "Inspect ELF64/32 headers: ABI, DT_NEEDED libs, PT_LOAD segments, and sections (.text/.rodata/.dynsym).",
            isWriteOp = false,
            params = listOf(
                ParamSpec("soPath", "string", "e.g. lib/arm64-v8a/libil2cpp.so", true, ""),
                ParamSpec("sessionId", "string", "Optional session ID", false, "")
            )
        ) { _, args ->
            val s = ModSessionManager.resolveSession(args.optStrOrNull("sessionId"))
            val path = ModSessionManager.sanitizeEntryPath(args.str("soPath"))
            val f = File(s.workDir, "ro_elf_${path.replace('/', '_')}").apply {
                parentFile?.mkdirs()
                writeBytes(s.readEffectiveBytes(path))
            }
            try {
                val info = ElfPatcher.inspectElf(f) ?: throw IllegalArgumentException("Not a valid ELF: $path")
                JSONObject()
                    .put("soPath", path)
                    .put("abi", info.abi ?: "unknown")
                    .put("is64", info.is64)
                    .put("fileSize", info.fileSize)
                    .put("neededLibs", JSONArray(info.neededLibs))
                    .put("loads", JSONArray().apply {
                        for (l in info.loads) {
                            put(
                                JSONObject().put("index", l.index)
                                    .put("flags", l.flags)
                                    .put("offsetHex", "0x" + java.lang.Long.toHexString(l.offset))
                                    .put("vaddrHex", "0x" + java.lang.Long.toHexString(l.vaddr))
                                    .put("filesz", l.filesz)
                                    .put("memsz", l.memsz)
                                    .put("alignHex", "0x" + java.lang.Long.toHexString(l.align))
                            )
                        }
                    })
                    .put("sections", JSONArray().apply {
                        for (sec in info.sections) {
                            if (sec.name.isEmpty() && sec.size == 0L) continue
                            put(
                                JSONObject().put("name", sec.name)
                                    .put("addrHex", "0x" + java.lang.Long.toHexString(sec.addr))
                                    .put("offsetHex", "0x" + java.lang.Long.toHexString(sec.offset))
                                    .put("size", sec.size)
                            )
                        }
                    })
            } finally {
                f.delete()
            }
        },
        ToolDef(
            name = "so_add_needed",
            category = "Native .so & IL2CPP",
            description = "Add a DT_NEEDED dependency to any .so (in-place slack or 16KB-aligned EOF PT_LOAD relocation).",
            isWriteOp = true,
            params = listOf(
                ParamSpec("soPath", "string", "Target .so path in APK e.g. lib/arm64-v8a/libmain.so", true, ""),
                ParamSpec("libName", "string", "Library filename e.g. libmymod.so", true, ""),
                ParamSpec("sessionId", "string", "Optional session ID", false, "")
            )
        ) { _, args ->
            val s = ModSessionManager.resolveSession(args.optStrOrNull("sessionId"))
            val path = ModSessionManager.sanitizeEntryPath(args.str("soPath"))
            val f = s.materializeWritableEntry(path)
            invalidateR2(s.id, path)
            val ok = ElfPatcher.addNeeded(f, args.str("libName"))
            require(ok) { "ElfPatcher.addNeeded failed on $path" }
            JSONObject().put("soPath", path).put("neededLibs", JSONArray(ElfPatcher.getNeeded(f))).put("newSize", f.length())
        },
        ToolDef(
            name = "so_alloc_code_cave",
            category = "Native .so & IL2CPP",
            description = "Append a new 16KB-aligned R+X PT_LOAD code cave at EOF (NOP-filled on ARM64) for trampoline hooks.",
            isWriteOp = true,
            params = listOf(
                ParamSpec("soPath", "string", "Target .so path in APK", true, ""),
                ParamSpec("sizeBytes", "integer", "Minimum cave size in bytes (aligned to 16KB)", false, "4096"),
                ParamSpec("executable", "boolean", "Map as R+X (true) or R+W (false)", false, "true"),
                ParamSpec("sessionId", "string", "Optional session ID", false, "")
            )
        ) { _, args ->
            val s = ModSessionManager.resolveSession(args.optStrOrNull("sessionId"))
            val path = ModSessionManager.sanitizeEntryPath(args.str("soPath"))
            val f = s.materializeWritableEntry(path)
            invalidateR2(s.id, path)
            val cave = ElfPatcher.allocCodeCave(f, args.optLong("sizeBytes", 4096L), args.optBoolean("executable", true))
                ?: throw IllegalStateException("No spare PHDR slot available for new PT_LOAD cave")
            JSONObject()
                .put("soPath", path)
                .put("fileOffsetHex", "0x" + java.lang.Long.toHexString(cave.fileOffset))
                .put("vaddrHex", "0x" + java.lang.Long.toHexString(cave.vaddr))
                .put("sizeBytes", cave.size)
        },
        ToolDef(
            name = "so_read_bytes",
            category = "Native .so & IL2CPP",
            description = "Read raw hex bytes at a file offset or virtual address (VA) in a .so.",
            isWriteOp = false,
            params = listOf(
                ParamSpec("soPath", "string", "e.g. lib/arm64-v8a/libil2cpp.so", true, ""),
                ParamSpec("address", "string", "Hex or decimal address e.g. 0x5d0", true, "0x0"),
                ParamSpec("addressType", "string", "file_offset | vaddr", false, "file_offset"),
                ParamSpec("length", "integer", "Byte count (max 4096)", false, "64"),
                ParamSpec("sessionId", "string", "Optional session ID", false, "")
            )
        ) { _, args ->
            val s = ModSessionManager.resolveSession(args.optStrOrNull("sessionId"))
            val path = ModSessionManager.sanitizeEntryPath(args.str("soPath"))
            val rawBytes = s.readEffectiveBytes(path)
            val addr = parseHexOrDecLong(args.str("address"))
            val off = resolveSoOffset(s, path, rawBytes, addr, args.str("addressType", "file_offset"))
            val len = args.optInt("length", 64).coerceIn(1, 4096)
            val slice = rawBytes.copyOfRange(off.toInt(), (off + len).toInt().coerceAtMost(rawBytes.size))
            JSONObject()
                .put("fileOffsetHex", "0x" + java.lang.Long.toHexString(off))
                .put("hex", slice.joinToString(" ") { "%02x".format(it) })
                .put("length", slice.size)
        },
        ToolDef(
            name = "so_write_bytes",
            category = "Native .so & IL2CPP",
            description = "Write raw hex bytes directly at a file offset or VA in a .so (auto-creates backup for revert).",
            isWriteOp = true,
            params = listOf(
                ParamSpec("soPath", "string", "Target .so path in APK", true, ""),
                ParamSpec("address", "string", "Hex or decimal offset/vaddr", true, ""),
                ParamSpec("hexBytes", "string", "Hex bytes e.g. 'e0 e1 84 d2 c0 03 5f d6'", true, ""),
                ParamSpec("addressType", "string", "file_offset | vaddr", false, "file_offset"),
                ParamSpec("sessionId", "string", "Optional session ID", false, "")
            )
        ) { _, args ->
            val s = ModSessionManager.resolveSession(args.optStrOrNull("sessionId"))
            val path = ModSessionManager.sanitizeEntryPath(args.str("soPath"))
            val f = s.materializeWritableEntry(path)
            invalidateR2(s.id, path)
            val patch = decodeHex(args.str("hexBytes"))
            require(patch.isNotEmpty()) { "hexBytes cannot be empty" }
            val addr = parseHexOrDecLong(args.str("address"))
            val off = resolveSoOffsetOnFile(f, addr, args.str("addressType", "file_offset"))
            RandomAccessFile(f, "rw").use { raf ->
                require(off + patch.size <= raf.length()) { "Write exceeds EOF" }
                raf.seek(off); raf.write(patch); raf.fd.sync()
            }
            JSONObject()
                .put("soPath", path)
                .put("fileOffsetHex", "0x" + java.lang.Long.toHexString(off))
                .put("bytesWritten", patch.size)
        },
        ToolDef(
            name = "so_disasm",
            category = "Native .so & IL2CPP",
            description = "Disassemble .so bytes at offset/VA (or raw hex input) using Capstone ARM64/ARM32/Thumb engine.",
            isWriteOp = false,
            params = listOf(
                ParamSpec("soPath", "string", "APK .so path (optional if hexBytes given)", false, ""),
                ParamSpec("address", "string", "Start address e.g. 0x5d0", false, "0x0"),
                ParamSpec("addressType", "string", "file_offset | vaddr", false, "file_offset"),
                ParamSpec("length", "integer", "Bytes to disassemble", false, "64"),
                ParamSpec("hexBytes", "string", "Optional raw hex bytes instead of reading from .so", false, ""),
                ParamSpec("arch", "string", "arm64 | arm32 | thumb", false, "arm64"),
                ParamSpec("sessionId", "string", "Optional session ID", false, "")
            )
        ) { _, args ->
            val addr = parseHexOrDecLong(args.str("address", "0x0"))
            val mode = NativeEngine.parseMode(args.optStrOrNull("arch"))
            val hexIn = args.optStrOrNull("hexBytes")
            val code = if (hexIn != null) {
                decodeHex(hexIn)
            } else {
                val s = ModSessionManager.resolveSession(args.optStrOrNull("sessionId"))
                val path = ModSessionManager.sanitizeEntryPath(args.str("soPath"))
                val raw = s.readEffectiveBytes(path)
                val off = resolveSoOffset(s, path, raw, addr, args.str("addressType", "file_offset"))
                val len = args.optInt("length", 64).coerceIn(4, 4096)
                raw.copyOfRange(off.toInt(), (off + len).toInt().coerceAtMost(raw.size))
            }
            val asmText = NativeEngine.disasm(code, addr, mode)
            JSONObject()
                .put("arch", args.str("arch", "arm64"))
                .put("startAddrHex", "0x" + java.lang.Long.toHexString(addr))
                .put("byteLength", code.size)
                .put("disassembly", asmText)
        },
        ToolDef(
            name = "so_asm_patch",
            category = "Native .so & IL2CPP",
            description = "Assemble ARM64/ARM32/Thumb instructions with Keystone, optionally write them straight into .so at offset/VA.",
            isWriteOp = true,
            params = listOf(
                ParamSpec("asm", "string", "Assembly lines e.g. 'mov w0, #1; ret'", true, "mov w0, #1; ret"),
                ParamSpec("address", "string", "Base address for PC-relative branches e.g. 0x5d0", false, "0x0"),
                ParamSpec("arch", "string", "arm64 | arm32 | thumb", false, "arm64"),
                ParamSpec("soPath", "string", "Target .so path to write (leave blank for assemble dry-run only)", false, ""),
                ParamSpec("addressType", "string", "file_offset | vaddr", false, "file_offset"),
                ParamSpec("applyPatch", "boolean", "Write assembled bytes into soPath", false, "false"),
                ParamSpec("sessionId", "string", "Optional session ID", false, "")
            )
        ) { _, args ->
            val addr = parseHexOrDecLong(args.str("address", "0x0"))
            val mode = NativeEngine.parseMode(args.optStrOrNull("arch"))
            val encoded = NativeEngine.assemble(args.str("asm"), addr, mode)
            val roundTrip = NativeEngine.disasm(encoded, addr, mode)
            val out = JSONObject()
                .put("bytesHex", encoded.joinToString(" ") { "%02x".format(it) })
                .put("sizeBytes", encoded.size)
                .put("verifyDisasm", roundTrip)

            val soPath = args.optStrOrNull("soPath")
            val apply = args.optBoolean("applyPatch", soPath != null)
            if (apply && soPath != null) {
                val s = ModSessionManager.resolveSession(args.optStrOrNull("sessionId"))
                val clean = ModSessionManager.sanitizeEntryPath(soPath)
                val f = s.materializeWritableEntry(clean)
                invalidateR2(s.id, clean)
                val off = resolveSoOffsetOnFile(f, addr, args.str("addressType", "file_offset"))
                RandomAccessFile(f, "rw").use { raf ->
                    require(off + encoded.size <= raf.length()) { "Patch exceeds EOF" }
                    raf.seek(off); raf.write(encoded); raf.fd.sync()
                }
                out.put("patched", true).put("soPath", clean).put("fileOffsetHex", "0x" + java.lang.Long.toHexString(off))
            } else {
                out.put("patched", false)
            }
            out
        },
        ToolDef(
            name = "so_patch_return",
            category = "Native .so & IL2CPP",
            description = "1-click ARM64 .so function stub patcher using Keystone: return bool, int32, int64, float, void (RET), or NOP N instructions.",
            isWriteOp = true,
            params = listOf(
                ParamSpec("soPath", "string", "Target .so path e.g. lib/arm64-v8a/libil2cpp.so", true, ""),
                ParamSpec("address", "string", "Target vaddr or file offset e.g. 0x123450", true, ""),
                ParamSpec("addressType", "string", "vaddr | file_offset", false, "vaddr"),
                ParamSpec("returnKind", "string", "bool | int | long | float | void | nop", true, "bool"),
                ParamSpec("value", "string", "Value e.g. true, 999999, 10.5 (or NOP count)", false, "true"),
                ParamSpec("applyPatch", "boolean", "Write bytes into .so (false = dry-run verify)", false, "true"),
                ParamSpec("sessionId", "string", "Optional session ID", false, "")
            )
        ) { _, args ->
            val kind = args.str("returnKind").trim().lowercase()
            val vStr = args.str("value", "").trim()
            val asmText = when (kind) {
                "void" -> "ret"
                "bool", "boolean" -> {
                    val b = if (vStr.lowercase() in setOf("true", "1", "yes")) 1 else 0
                    "movz w0, #$b; ret"
                }
                "int", "int32", "integer" -> buildArm64MovW0Asm(vStr.toLong().toInt()) + "; ret"
                "float" -> {
                    val bits = java.lang.Float.floatToRawIntBits(vStr.toFloat())
                    buildArm64MovW0Asm(bits) + "; fmov s0, w0; ret"
                }
                "long", "int64" -> buildArm64MovX0Asm(vStr.toLong()) + "; ret"
                "nop" -> {
                    val cnt = (vStr.toIntOrNull() ?: 1).coerceIn(1, 32)
                    List(cnt) { "nop" }.joinToString("; ")
                }
                else -> throw IllegalArgumentException("Unsupported returnKind: $kind")
            }
            val addr = parseHexOrDecLong(args.str("address"))
            val encoded = NativeEngine.assemble(asmText, addr, NativeEngine.MODE_ARM64)
            val roundTrip = NativeEngine.disasm(encoded, addr, NativeEngine.MODE_ARM64)
            val out = JSONObject()
                .put("asm", asmText)
                .put("bytesHex", encoded.joinToString(" ") { "%02x".format(it) })
                .put("sizeBytes", encoded.size)
                .put("verifyDisasm", roundTrip)
            if (args.optBoolean("applyPatch", true)) {
                val s = ModSessionManager.resolveSession(args.optStrOrNull("sessionId"))
                val clean = ModSessionManager.sanitizeEntryPath(args.str("soPath"))
                val f = s.materializeWritableEntry(clean)
                invalidateR2(s.id, clean)
                val off = resolveSoOffsetOnFile(f, addr, args.str("addressType", "vaddr"))
                RandomAccessFile(f, "rw").use { raf ->
                    require(off + encoded.size <= raf.length()) { "Patch exceeds EOF" }
                    raf.seek(off); raf.write(encoded); raf.fd.sync()
                }
                out.put("patched", true).put("soPath", clean).put("fileOffsetHex", "0x" + java.lang.Long.toHexString(off))
            } else {
                out.put("patched", false)
            }
            out
        },
        ToolDef(
            name = "so_symbols_and_strings",
            category = "Native .so & IL2CPP",
            description = "Fast pure-Kotlin ELF .dynsym exports/imports, JNI_OnLoad/Java_* symbols, and .rodata strings with vaddr + file offsets (no r2 startup cost).",
            isWriteOp = false,
            params = listOf(
                ParamSpec("soPath", "string", "Target .so path e.g. lib/arm64-v8a/libnative.so", true, ""),
                ParamSpec("query", "string", "Optional case-insensitive filter keyword", false, ""),
                ParamSpec("limit", "integer", "Max hits per section", false, "150"),
                ParamSpec("sessionId", "string", "Optional session ID", false, "")
            )
        ) { _, args ->
            val s = ModSessionManager.resolveSession(args.optStrOrNull("sessionId"))
            val clean = ModSessionManager.sanitizeEntryPath(args.str("soPath"))
            val ov = s.overlayFile(clean)
            val file = if (ov.exists()) ov else {
                File(s.workDir, "ro_$clean").apply {
                    parentFile?.mkdirs()
                    if (!exists()) writeBytes(s.readEffectiveBytes(clean))
                }
            }
            ElfPatcher.extractSymbolsAndStrings(file, args.optStrOrNull("query"), args.optInt("limit", 150))
        },
        ToolDef(
            name = "il2cpp_parse",
            category = "Native .so & IL2CPP",
            description = "Parse Unity global-metadata.dat + libil2cpp.so to search C# types/methods/strings and resolve exact ARM64 vaddr + file offsets.",
            isWriteOp = false,
            params = listOf(
                ParamSpec("query", "string", "Keyword e.g. Player, Speed, Health, Coin, License", false, ""),
                ParamSpec("scope", "string", "all | types | methods | strings", false, "all"),
                ParamSpec("metadataPath", "string", "APK path to global-metadata.dat", false, "assets/bin/Data/Managed/Metadata/global-metadata.dat"),
                ParamSpec("soPath", "string", "APK path to libil2cpp.so for offset resolution", false, "lib/arm64-v8a/libil2cpp.so"),
                ParamSpec("limit", "integer", "Max results", false, "80"),
                ParamSpec("sessionId", "string", "Optional session ID", false, "")
            )
        ) { _, args ->
            val s = ModSessionManager.resolveSession(args.optStrOrNull("sessionId"))
            val mPath = ModSessionManager.sanitizeEntryPath(
                args.str("metadataPath", "assets/bin/Data/Managed/Metadata/global-metadata.dat")
            )
            val soPath = ModSessionManager.sanitizeEntryPath(
                args.str("soPath", "lib/arm64-v8a/libil2cpp.so")
            )
            val tmpMeta = File(s.workDir, "ro_il2cpp_meta.dat").apply {
                parentFile?.mkdirs()
                writeBytes(s.readEffectiveBytes(mPath))
            }
            val tmpSo = if (s.hasEntry(soPath)) {
                File(s.workDir, "ro_il2cpp_so.so").apply {
                    parentFile?.mkdirs()
                    writeBytes(s.readEffectiveBytes(soPath))
                }
            } else null
            try {
                Il2CppParser.inspectAndSearch(
                    metadataFile = tmpMeta,
                    libIl2CppFile = tmpSo,
                    query = args.optStrOrNull("query"),
                    scope = args.str("scope", "all"),
                    limit = args.optInt("limit", 80)
                )
            } finally {
                tmpMeta.delete()
                tmpSo?.delete()
            }
        },

        // ==================== 7. RADARE2 + R2GHIDRA DECOMPILER ====================
        ToolDef(
            name = "r2_analyze",
            category = "Ghidra & R2 (.so)",
            description = "Analyze a .so with radare2 (`aa` or `aaa`) and return function count + imports/exports summary.",
            isWriteOp = false,
            params = listOf(
                ParamSpec("soPath", "string", "e.g. lib/arm64-v8a/libnative.so", true, ""),
                ParamSpec("level", "string", "aa | aaa", false, "aaa"),
                ParamSpec("sessionId", "string", "Optional session ID", false, "")
            )
        ) { ctx, args ->
            val s = ModSessionManager.resolveSession(args.optStrOrNull("sessionId"))
            val r2 = getOrOpenR2(ctx, s, args.str("soPath"))
            val cmd = if (args.str("level", "aaa").lowercase() == "aa") "aa" else "aaa"
            r2.cmd(cmd)
            val fnCount = r2.cmd("aflc").trim().toIntOrNull() ?: 0
            val exportsSample = r2.cmd("iEj").trim()
            JSONObject()
                .put("analysis", cmd)
                .put("functionCount", fnCount)
                .put("exportsJson", exportsSample.take(12000))
        },
        ToolDef(
            name = "r2_search",
            category = "Ghidra & R2 (.so)",
            description = "Search functions, strings, imports, exports, or XREFs in an unknown .so via radare2.",
            isWriteOp = false,
            params = listOf(
                ParamSpec("soPath", "string", "Target .so path in APK", true, ""),
                ParamSpec("kind", "string", "functions | strings | exports | imports | xrefs_to | xrefs_from", true, "strings"),
                ParamSpec("filterOrAddr", "string", "Substring filter (for functions/strings) or hex address (for xrefs)", false, ""),
                ParamSpec("limit", "integer", "Max lines", false, "80"),
                ParamSpec("sessionId", "string", "Optional session ID", false, "")
            )
        ) { ctx, args ->
            val s = ModSessionManager.resolveSession(args.optStrOrNull("sessionId"))
            val r2 = getOrOpenR2(ctx, s, args.str("soPath"))
            val kind = args.str("kind", "strings").lowercase()
            val q = args.str("filterOrAddr")
            val raw = when (kind) {
                "functions" -> r2.cmd("afl")
                "exports" -> r2.cmd("iE")
                "imports" -> r2.cmd("ii")
                "xrefs_to" -> r2.cmd("axtj @ $q")
                "xrefs_from" -> r2.cmd("axfj @ $q")
                else -> r2.cmd("izz")
            }
            val maxLines = args.optInt("limit", 80).coerceIn(1, 500)
            val lines = raw.lineSequence()
                .filter { it.isNotBlank() && (q.isBlank() || kind.startsWith("xref") || it.contains(q, ignoreCase = true)) }
                .take(maxLines)
                .joinToString("\n")
            JSONObject().put("kind", kind).put("output", lines)
        },
        ToolDef(
            name = "r2_decompile_c",
            category = "Ghidra & R2 (.so)",
            description = "Decompile ANY function/address inside ANY .so into Ghidra pseudo-C (`pdg`) + assembly fallback (`pdf`).",
            isWriteOp = false,
            params = listOf(
                ParamSpec("soPath", "string", "Target .so path in APK", true, ""),
                ParamSpec("target", "string", "Function symbol or hex address e.g. 0x5d0 or sym.Java_...", true, ""),
                ParamSpec("runAutoAnalysis", "boolean", "Run `aa` if functions not yet discovered", false, "true"),
                ParamSpec("sessionId", "string", "Optional session ID", false, "")
            )
        ) { ctx, args ->
            val s = ModSessionManager.resolveSession(args.optStrOrNull("sessionId"))
            val r2 = getOrOpenR2(ctx, s, args.str("soPath"))
            val target = args.str("target").trim()
            if (args.optBoolean("runAutoAnalysis", true)) {
                val count = r2.cmd("aflc").trim().toIntOrNull() ?: 0
                if (count == 0) r2.cmd("aa")
            }
            val fnInfo = r2.cmd("afij @ $target").trim()
            if (fnInfo.isEmpty() || fnInfo == "[]") {
                r2.cmd("af @ $target")
            }
            val cCode = r2.cmd("pdg @ $target")
            var asmCode = r2.cmd("pdf @ $target")
            var fallbackLinear = false
            if (asmCode.isBlank()) {
                asmCode = r2.cmd("pd 40 @ $target")
                fallbackLinear = asmCode.isNotBlank()
            }
            JSONObject()
                .put("target", target)
                .put("pseudoC", cCode)
                .put("disasm", asmCode)
                .put("fallbackLinearDisasm", fallbackLinear)
        },
        ToolDef(
            name = "r2_cmd",
            category = "Ghidra & R2 (.so)",
            description = "Run any custom radare2 command on an APK .so (e.g. `pd 32 @ 0x1000`, `px 64 @ 0x2000`, `afij`).",
            isWriteOp = false,
            params = listOf(
                ParamSpec("soPath", "string", "Target .so path in APK", true, ""),
                ParamSpec("cmd", "string", "radare2 command", true, "iI"),
                ParamSpec("sessionId", "string", "Optional session ID", false, "")
            )
        ) { ctx, args ->
            val s = ModSessionManager.resolveSession(args.optStrOrNull("sessionId"))
            val r2 = getOrOpenR2(ctx, s, args.str("soPath"))
            val out = r2.cmd(args.str("cmd"))
            JSONObject().put("cmd", args.str("cmd")).put("output", out)
        }
    )

    private fun resolveSoOffset(
        session: ModSessionManager.Session,
        path: String,
        rawBytes: ByteArray,
        addr: Long,
        addrType: String
    ): Long {
        if (addrType.lowercase() != "vaddr") {
            require(addr in 0 until rawBytes.size.toLong()) { "file_offset out of bounds: 0x${java.lang.Long.toHexString(addr)}" }
            return addr
        }
        val tmp = File(session.workDir, "ro_va_${path.replace('/', '_')}").apply {
            parentFile?.mkdirs()
            writeBytes(rawBytes)
        }
        return try {
            ElfPatcher.vaddrToFileOffset(tmp, addr)
                ?: throw IllegalArgumentException("vaddr 0x${java.lang.Long.toHexString(addr)} not mapped in any PT_LOAD")
        } finally {
            tmp.delete()
        }
    }

    private fun resolveSoOffsetOnFile(file: File, addr: Long, addrType: String): Long {
        if (addrType.lowercase() != "vaddr") {
            require(addr in 0 until file.length()) { "file_offset out of bounds" }
            return addr
        }
        return ElfPatcher.vaddrToFileOffset(file, addr)
            ?: throw IllegalArgumentException("vaddr 0x${java.lang.Long.toHexString(addr)} not mapped in PT_LOAD")
    }

    private fun buildArm64MovW0Asm(value: Int): String {
        val u = value.toLong() and 0xFFFFFFFFL
        val lo = (u and 0xFFFFL).toInt()
        val hi = ((u ushr 16) and 0xFFFFL).toInt()
        return if (hi == 0) "movz w0, #0x${Integer.toHexString(lo)}"
        else "movz w0, #0x${Integer.toHexString(lo)}; movk w0, #0x${Integer.toHexString(hi)}, lsl #16"
    }

    private fun buildArm64MovX0Asm(value: Long): String {
        if (value == 0L) return "movz x0, #0x0"
        val parts = mutableListOf<String>()
        for (shift in intArrayOf(0, 16, 32, 48)) {
            val chunk = ((value ushr shift) and 0xFFFFL).toInt()
            if (parts.isEmpty() && (chunk != 0 || shift == 48)) {
                parts += if (shift == 0) "movz x0, #0x${Integer.toHexString(chunk)}"
                else "movz x0, #0x${Integer.toHexString(chunk)}, lsl #$shift"
            } else if (chunk != 0) {
                parts += "movk x0, #0x${Integer.toHexString(chunk)}, lsl #$shift"
            }
        }
        return parts.joinToString("; ")
    }

    private fun decodeHex(input: String): ByteArray {
        val clean = input.replace(Regex("[^0-9a-fA-F]"), "")
        require(clean.length % 2 == 0) { "Odd number of hex digits" }
        val out = ByteArray(clean.length / 2)
        for (i in out.indices) {
            out[i] = clean.substring(i * 2, i * 2 + 2).toInt(16).toByte()
        }
        return out
    }
}
