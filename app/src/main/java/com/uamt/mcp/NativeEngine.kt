package com.uamt.mcp

/**
 * JNI bridge matching exported symbols in libuamt_asm.so (Capstone 5 + Keystone ARM64/ARM).
 * Package name MUST stay `com.uamt.mcp` to match compiled JNI signatures.
 */
object NativeEngine {

    const val MODE_ARM64 = 0
    const val MODE_ARM32 = 1
    const val MODE_THUMB = 2

    private val loaded: Boolean by lazy {
        runCatching {
            System.loadLibrary("uamt_asm")
            true
        }.getOrElse { false }
    }

    fun isAvailable(): Boolean = loaded

    fun parseMode(arch: String?): Int = when (arch?.lowercase()?.trim()) {
        "arm", "arm32", "armeabi-v7a" -> MODE_ARM32
        "thumb", "thumb2" -> MODE_THUMB
        else -> MODE_ARM64
    }

    fun version(): String {
        check(loaded) { "libuamt_asm.so failed to load (arm64-v8a required)" }
        return nativeVersion()
    }

    fun disasm(code: ByteArray, addr: Long = 0L, mode: Int = MODE_ARM64): String {
        check(loaded) { "libuamt_asm.so failed to load" }
        return nativeDisasm(code, addr, mode)
    }

    fun assemble(asmText: String, addr: Long = 0L, mode: Int = MODE_ARM64): ByteArray {
        check(loaded) { "libuamt_asm.so failed to load" }
        return nativeAsm(asmText, addr, mode)
    }

    @JvmStatic
    external fun nativeVersion(): String

    @JvmStatic
    external fun nativeDisasm(code: ByteArray, addr: Long, mode: Int): String

    @JvmStatic
    external fun nativeAsm(text: String, addr: Long, mode: Int): ByteArray
}
