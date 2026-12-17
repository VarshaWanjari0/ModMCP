package com.modmcp.app.core.sign

import android.content.Context
import com.android.apksig.ApkSigner
import java.io.File

object ApkSignerHelper {

    fun sign(context: Context, inputApk: File, outputApk: File) {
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
            .setCreatedBy("ModMCP Studio")
            .build()
            .sign()
    }
}
