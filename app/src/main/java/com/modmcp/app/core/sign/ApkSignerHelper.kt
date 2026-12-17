package com.modmcp.app.core.sign

import android.content.Context
import com.android.apksig.ApkSigner
import com.reandroid.arsc.chunk.xml.AndroidManifestBlock
import java.io.ByteArrayInputStream
import java.io.File
import java.util.zip.ZipFile

object ApkSignerHelper {

    private val MIN_SDK_REGEX = Regex("""minSdkVersion\s*=\s*"(\d+)"""")

    private fun extractMinSdkVersion(inputApk: File): Int {
        return ZipFile(inputApk).use { zf ->
            val manifestEntry = zf.getEntry("AndroidManifest.xml")
                ?: throw IllegalStateException(
                    "APK is missing AndroidManifest.xml (${zf.size()} entries in ${inputApk.name})"
                )
            val bytes = zf.getInputStream(manifestEntry).use { it.readBytes() }
            runCatching {
                val manifest = AndroidManifestBlock().apply { readBytes(ByteArrayInputStream(bytes)) }
                MIN_SDK_REGEX.find(manifest.serializeToXml())?.groupValues?.getOrNull(1)?.toIntOrNull()
            }.getOrNull()?.coerceIn(1, 36) ?: 21
        }
    }

    fun sign(context: Context, inputApk: File, outputApk: File) {
        val minSdk = extractMinSdkVersion(inputApk)
        val key = KeyManager.getOrCreateKey(context)
        val signerConfig = ApkSigner.SignerConfig.Builder(
            "MODMCP",
            key.privateKey,
            listOf(key.certificate)
        ).build()

        outputApk.parentFile?.mkdirs()
        ApkSigner.Builder(listOf(signerConfig))
            .setInputApk(inputApk)
            .setOutputApk(outputApk)
            .setMinSdkVersion(minSdk)
            .setV1SigningEnabled(true)
            .setV2SigningEnabled(true)
            .setV3SigningEnabled(minSdk >= 28)
            .setCreatedBy("ModMCP Studio")
            .build()
            .sign()
    }
}
