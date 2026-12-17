package com.modmcp.app.core.bundle

import android.content.Context
import com.modmcp.app.core.perf.PerfConfig
import com.modmcp.app.core.sign.ApkSignerHelper
import com.modmcp.app.core.storage.WorkspaceSandbox
import com.modmcp.app.core.zip.ZipAligner
import com.reandroid.apk.ApkBundle
import org.json.JSONArray
import org.json.JSONObject
import java.io.File
import java.io.FileOutputStream
import java.util.zip.ZipFile
import java.util.zip.ZipInputStream

/**
 * Converts split APK bundles (.xapk, .apks, .apkm, .zip) inside the authorized SAF workspace
 * into a single 16KB-ZipAligned, signed APK using REAndroid/ARSCLib ApkBundle + ZipAligner + apksig.
 */
object BundleMerger {

    data class MergeResult(
        val outputWorkspacePath: String,
        val outputUriString: String,
        val mergedModules: List<String>,
        val skippedModules: List<String>,
        val obbEntries: List<String>,
        val sizeBytes: Long,
        val elapsedMs: Long
    )

    fun mergeBundleFromWorkspace(
        context: Context,
        bundleRelPath: String,
        outputName: String? = null,
        abiFilter: String = "arm64-v8a",
        compressNativeLibs: Boolean = true
    ): MergeResult {
        val t0 = System.currentTimeMillis()
        val workRoot = File(context.cacheDir, "bundle_${System.currentTimeMillis()}").apply { mkdirs() }
        val bundleFile = File(workRoot, "input_bundle.zip")
        val apksDir = File(workRoot, "splits").apply { mkdirs() }
        val mergedUnsigned = File(workRoot, "merged_unsigned.apk")
        val alignedApk = File(workRoot, "merged_aligned.apk")
        val signedApk = File(workRoot, "merged_signed.apk")

        try {
            WorkspaceSandbox.copyFromWorkspaceToTemp(context, bundleRelPath, bundleFile)

            val obbFound = mutableListOf<String>()
            val extractedApks = mutableListOf<File>()
            ZipInputStream(bundleFile.inputStream().buffered()).use { zis ->
                while (true) {
                    val entry = zis.nextEntry ?: break
                    if (entry.isDirectory) continue
                    val name = entry.name.replace('\\', '/')
                    val base = File(name).name
                    if (name.lowercase().endsWith(".obb")) {
                        obbFound += name
                        continue
                    }
                    if (base.lowercase().endsWith(".apk")) {
                        val out = File(apksDir, "${extractedApks.size}_${base.replace(Regex("[^A-Za-z0-9._-]"), "_")}")
                        FileOutputStream(out).use { fos -> zis.copyTo(fos) }
                        extractedApks += out
                    }
                }
            }
            require(extractedApks.isNotEmpty()) { "No .apk files found inside bundle: $bundleRelPath" }

            val filterNorm = abiFilter.trim().lowercase().replace('-', '_')
            val allOtherAbis = listOf("armeabi_v7a", "armeabi", "x86_64", "x86", "mips", "mips64")
            val skipped = mutableListOf<String>()
            val kept = mutableListOf<String>()

            if (filterNorm.isNotEmpty() && filterNorm != "all" && filterNorm != "none") {
                for (apk in extractedApks.toList()) {
                    val n = apk.name.lowercase()
                    val isForeignAbiSplit = allOtherAbis.any { other ->
                        other != filterNorm && (n.contains(".$other.") || n.contains("_$other.") || n.contains("-$other."))
                    }
                    if (isForeignAbiSplit) {
                        skipped += apk.name
                        apk.delete()
                    } else {
                        kept += apk.name
                    }
                }
            } else {
                kept += extractedApks.map { it.name }
            }

            ApkBundle().use { bundle ->
                bundle.loadApkDirectory(apksDir, false)
                val merged = bundle.mergeModules(true)
                merged.apkSignatureBlock = null
                merged.writeApk(mergedUnsigned)
            }

            ZipFile(mergedUnsigned).use { zf ->
                require(zf.size() > 0 && zf.getEntry("AndroidManifest.xml") != null) {
                    "Bundle merge produced invalid APK without AndroidManifest.xml (entries=${zf.size()})"
                }
            }

            val perf = PerfConfig.profile(context)
            ZipAligner.rebuild(
                sourceApk = mergedUnsigned,
                output = alignedApk,
                replacements = emptyMap(),
                additions = emptyMap(),
                workers = perf.heavyWorkers,
                storeNativeLibs = !compressNativeLibs,
                storeResourcesArsc = true
            )
            ApkSignerHelper.sign(context, alignedApk, signedApk)

            val baseName = File(bundleRelPath).nameWithoutExtension
            val reqName = outputName?.trim()?.takeIf { it.isNotBlank() } ?: "merged_${baseName}.apk"
            val finalName = if (reqName.lowercase().endsWith(".apk")) reqName else "$reqName.apk"
            val doc = WorkspaceSandbox.writeNewFileFromTemp(context, signedApk, finalName)

            return MergeResult(
                outputWorkspacePath = doc.name ?: finalName,
                outputUriString = doc.uri.toString(),
                mergedModules = kept,
                skippedModules = skipped,
                obbEntries = obbFound,
                sizeBytes = signedApk.length(),
                elapsedMs = System.currentTimeMillis() - t0
            )
        } finally {
            workRoot.deleteRecursively()
        }
    }

    fun MergeResult.toJson(): JSONObject = JSONObject()
        .put("outputWorkspacePath", outputWorkspacePath)
        .put("outputUri", outputUriString)
        .put("mergedModules", JSONArray(mergedModules))
        .put("skippedModules", JSONArray(skippedModules))
        .put("obbEntries", JSONArray(obbEntries))
        .put("sizeBytes", sizeBytes)
        .put("elapsedMs", elapsedMs)
}
