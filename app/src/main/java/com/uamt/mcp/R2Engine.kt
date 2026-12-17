package com.uamt.mcp

import android.content.Context
import java.io.File
import java.io.FileOutputStream

/**
 * JNI bridge matching exported symbols in libuamt_r2.so (radare2 + libcore_r2ghidra.so).
 * Package name MUST stay `com.uamt.mcp` to match compiled JNI signatures.
 */
object R2Engine {

    private val loaded: Boolean by lazy {
        runCatching {
            System.loadLibrary("uamt_r2")
            true
        }.getOrElse { false }
    }

    fun isAvailable(): Boolean = loaded

    /** Extracts trimmed ARM/AArch64 Ghidra Sleigh tables from assets/sleigh/ once into filesDir. */
    fun ensureSleighDir(context: Context): File {
        val dir = File(context.filesDir, "sleigh")
        val marker = File(dir, ".ready_v1")
        if (marker.exists() && File(dir, "AARCH64.sla").exists()) return dir

        dir.mkdirs()
        val files = context.assets.list("sleigh").orEmpty()
        for (name in files) {
            val dst = File(dir, name)
            context.assets.open("sleigh/$name").use { inp ->
                FileOutputStream(dst).use { out -> inp.copyTo(out) }
            }
        }
        marker.writeText("ok")
        return dir
    }

    class Session internal constructor(
        private var handle: Long,
        val sleighDir: File
    ) : AutoCloseable {
        private val lock = Any()

        fun cmd(command: String): String = synchronized(lock) {
            check(handle != 0L) { "R2 session closed" }
            // Ensure sleighhome config is set even if plugin initialized lazily
            nativeCmd(handle, "e r2ghidra.sleighhome=${sleighDir.absolutePath}")
            nativeCmd(handle, command)
        }

        override fun close() = synchronized(lock) {
            if (handle != 0L) {
                nativeClose(handle)
                handle = 0L
            }
        }
    }

    fun open(context: Context, targetSo: File): Session {
        check(loaded) { "libuamt_r2.so failed to load (arm64-v8a required)" }
        val sleighDir = ensureSleighDir(context)
        val ghidraPlugin = File(context.applicationInfo.nativeLibraryDir, "libcore_r2ghidra.so")
        val pluginPath = if (ghidraPlugin.exists()) ghidraPlugin.absolutePath else ""
        val h = nativeOpen(targetSo.absolutePath, pluginPath, sleighDir.absolutePath)
        check(h != 0L) { "radare2 failed to open ${targetSo.name}" }
        return Session(h, sleighDir)
    }

    @JvmStatic
    external fun nativeOpen(path: String, ghidraPlugin: String, sleighHome: String): Long

    @JvmStatic
    external fun nativeCmd(handle: Long, cmd: String): String

    @JvmStatic
    external fun nativeClose(handle: Long)
}
