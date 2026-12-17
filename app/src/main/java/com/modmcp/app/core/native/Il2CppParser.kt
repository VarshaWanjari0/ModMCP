package com.modmcp.app.core.native

import com.modmcp.app.core.elf.ElfPatcher
import org.json.JSONArray
import org.json.JSONObject
import java.io.File
import java.io.RandomAccessFile
import java.nio.ByteBuffer
import java.nio.ByteOrder

/**
 * Pure-Kotlin Unity IL2CPP `global-metadata.dat` + `libil2cpp.so` (arm64-v8a) inspector & method resolver.
 * - Parses images, types, methods, tokens, and string literals from `global-metadata.dat` (v24-v31+).
 * - Scans `libil2cpp.so` `.rela.dyn` + `.data.rel.ro`/`.data` for `Il2CppCodeGenModule` tables to resolve
 *   exact `vaddrHex` and `fileOffsetHex` for C# methods without external dependencies.
 */
object Il2CppParser {

    private const val SANITY = 0xFAB11BAF.toInt()
    private const val R_AARCH64_RELATIVE = 1027L
    private const val SHT_RELA = 4L

    data class MetadataHeader(
        val version: Int,
        val stringLiteralOffset: Int,
        val stringLiteralSize: Int,
        val stringLiteralDataOffset: Int,
        val stringLiteralDataSize: Int,
        val stringOffset: Int,
        val stringSize: Int,
        val methodsOffset: Int,
        val methodsSize: Int,
        val fieldsOffset: Int,
        val fieldsSize: Int,
        val typeDefinitionsOffset: Int,
        val typeDefinitionsSize: Int,
        val imagesOffset: Int,
        val imagesSize: Int
    )

    private data class ImageInfo(
        val name: String,
        val typeStart: Int,
        val typeCount: Int
    )

    private data class ModulePointers(
        val imageName: String,
        val methodCount: Int,
        val pointersVaddr: Long
    )

    private fun readHeader(raf: RandomAccessFile): MetadataHeader {
        val hdrBytes = ByteArray(256)
        raf.seek(0)
        val n = raf.read(hdrBytes)
        require(n >= 192) { "global-metadata.dat too small" }
        val bb = ByteBuffer.wrap(hdrBytes, 0, n).order(ByteOrder.LITTLE_ENDIAN)
        val sanity = bb.getInt(0)
        require(sanity == SANITY) {
            "Invalid IL2CPP metadata magic 0x${Integer.toHexString(sanity)} (expected 0xFAB11BAF — metadata may be encrypted/obfuscated)"
        }
        val ver = bb.getInt(4)
        val fileLen = raf.length().toInt()
        fun validPair(o: Int, s: Int, stride: Int): Boolean =
            o > 0 && s > 0 && o + s <= fileLen && s % stride == 0

        val strLitOff = bb.getInt(8)
        val strLitSz = bb.getInt(12)
        val strLitDataOff = bb.getInt(16)
        val strLitDataSz = bb.getInt(20)
        val strOff = bb.getInt(24)
        val strSz = bb.getInt(28)
        val methodsOff = bb.getInt(48)
        val methodsSz = bb.getInt(52)

        val (fieldsOff, fieldsSz) = when {
            validPair(bb.getInt(72), bb.getInt(76), 12) -> bb.getInt(72) to bb.getInt(76)
            validPair(bb.getInt(64), bb.getInt(68), 12) -> bb.getInt(64) to bb.getInt(68)
            else -> bb.getInt(72) to bb.getInt(76)
        }

        var typeOff = bb.getInt(160)
        var typeSz = bb.getInt(164)
        var imgOff = bb.getInt(168)
        var imgSz = bb.getInt(172)
        if (ver >= 27) {
            for (pos in listOf(160, 152, 144, 136, 168)) {
                val o = bb.getInt(pos)
                val s = bb.getInt(pos + 4)
                if (o in 256 until fileLen && s > 0 && o + s <= fileLen) {
                    if (s % 88 == 0 || s % 92 == 0 || s % 96 == 0 || s % 100 == 0 || s % 104 == 0) {
                        typeOff = o; typeSz = s
                        imgOff = bb.getInt(pos + 8); imgSz = bb.getInt(pos + 12)
                        break
                    }
                }
            }
        }

        return MetadataHeader(
            version = ver,
            stringLiteralOffset = strLitOff, stringLiteralSize = strLitSz,
            stringLiteralDataOffset = strLitDataOff, stringLiteralDataSize = strLitDataSz,
            stringOffset = strOff, stringSize = strSz,
            methodsOffset = methodsOff, methodsSize = methodsSz,
            fieldsOffset = fieldsOff, fieldsSize = fieldsSz,
            typeDefinitionsOffset = typeOff, typeDefinitionsSize = typeSz,
            imagesOffset = imgOff, imagesSize = imgSz
        )
    }

    private fun readStringAt(strTable: ByteArray, index: Int): String {
        if (index < 0 || index >= strTable.size) return ""
        var end = index
        while (end < strTable.size && strTable[end].toInt() != 0) end++
        return String(strTable, index, end - index, Charsets.UTF_8)
    }

    fun inspectAndSearch(
        metadataFile: File,
        libIl2CppFile: File? = null,
        query: String? = null,
        scope: String = "all",
        limit: Int = 80
    ): JSONObject {
        RandomAccessFile(metadataFile, "r").use { raf ->
            val hdr = readHeader(raf)
            val fileLen = raf.length()
            val isLegacyStructLayout = hdr.version in 24..31

            val strTable = if (
                hdr.stringOffset > 0 && hdr.stringSize > 0 &&
                hdr.stringOffset.toLong() + hdr.stringSize <= fileLen &&
                hdr.stringSize <= 32 * 1024 * 1024
            ) {
                ByteArray(hdr.stringSize).also {
                    raf.seek(hdr.stringOffset.toLong())
                    raf.readFully(it)
                }
            } else ByteArray(0)

            val q = query?.trim()?.lowercase()?.takeIf { it.isNotBlank() }
            val sc = scope.lowercase().trim()
            val maxHits = limit.coerceIn(1, 300)

            val typeMatches = JSONArray()
            val methodMatches = JSONArray()
            val stringLitMatches = JSONArray()
            val stringTableMatches = JSONArray()

            var typeCount = 0
            var methodCount = 0
            var fieldCount = 0
            var images: List<ImageInfo> = emptyList()
            var soResolver: Arm64CodeGenResolver? = null

            if (isLegacyStructLayout) {
                val typeStride = listOf(88, 92, 96, 100, 104, 84).firstOrNull { stride ->
                    if (hdr.typeDefinitionsSize <= 0 || hdr.typeDefinitionsSize % stride != 0) return@firstOrNull false
                    if (hdr.typeDefinitionsOffset.toLong() + hdr.typeDefinitionsSize > fileLen) return@firstOrNull false
                    raf.seek(hdr.typeDefinitionsOffset.toLong())
                    val buf = ByteArray(stride * minOf(5, hdr.typeDefinitionsSize / stride))
                    raf.readFully(buf)
                    val bb = ByteBuffer.wrap(buf).order(ByteOrder.LITTLE_ENDIAN)
                    val nIdx = bb.getInt(0)
                    val nsIdx = bb.getInt(4)
                    nIdx in 0 until strTable.size && nsIdx in 0 until strTable.size &&
                        readStringAt(strTable, nIdx).all { it.code in 32..126 }
                } ?: 88

                val methodStride = when {
                    hdr.version >= 29 && hdr.methodsSize % 32 == 0 -> 32
                    hdr.methodsSize % 40 == 0 -> 40
                    hdr.methodsSize % 36 == 0 -> 36
                    hdr.methodsSize % 32 == 0 -> 32
                    else -> 40
                }

                typeCount = if (hdr.typeDefinitionsSize > 0) hdr.typeDefinitionsSize / typeStride else 0
                methodCount = if (hdr.methodsSize > 0) hdr.methodsSize / methodStride else 0
                fieldCount = if (hdr.fieldsSize > 0) hdr.fieldsSize / 12 else 0

                images = parseImages(raf, hdr, strTable)
                val tdBuf = if (
                    typeCount > 0 && hdr.typeDefinitionsSize <= 32 * 1024 * 1024 &&
                    hdr.typeDefinitionsOffset.toLong() + hdr.typeDefinitionsSize <= fileLen
                ) {
                    ByteArray(hdr.typeDefinitionsSize).also {
                        raf.seek(hdr.typeDefinitionsOffset.toLong()); raf.readFully(it)
                    }
                } else null

                val typeMethodRanges = if (tdBuf != null && typeCount > 0 && methodCount > 0) {
                    detectTypeMethodRanges(tdBuf, typeStride, typeCount, methodCount)
                } else null

                if ((sc == "all" || sc == "types" || sc == "classes") && tdBuf != null && q != null) {
                    val bb = ByteBuffer.wrap(tdBuf).order(ByteOrder.LITTLE_ENDIAN)
                    for (i in 0 until typeCount) {
                        if (typeMatches.length() >= maxHits) break
                        val base = i * typeStride
                        if (base + 8 > tdBuf.size) break
                        val name = readStringAt(strTable, bb.getInt(base))
                        val ns = readStringAt(strTable, bb.getInt(base + 4))
                        val full = if (ns.isEmpty()) name else "$ns.$name"
                        if (full.lowercase().contains(q)) {
                            val imgName = findImageForType(images, i)?.name ?: ""
                            typeMatches.put(
                                JSONObject()
                                    .put("typeIndex", i)
                                    .put("assembly", imgName)
                                    .put("name", full)
                            )
                        }
                    }
                }

                soResolver = if (libIl2CppFile != null && libIl2CppFile.exists() && images.isNotEmpty()) {
                    runCatching { buildArm64CodeGenResolver(libIl2CppFile, images.map { it.name }) }.getOrNull()
                } else null

                if ((sc == "all" || sc == "methods") && methodCount > 0 && q != null &&
                    hdr.methodsOffset.toLong() + hdr.methodsSize <= fileLen
                ) {
                    val mBuf = ByteArray(hdr.methodsSize.coerceAtMost(48 * 1024 * 1024))
                    raf.seek(hdr.methodsOffset.toLong())
                    raf.readFully(mBuf)
                    val bb = ByteBuffer.wrap(mBuf).order(ByteOrder.LITTLE_ENDIAN)
                    val tdBb = tdBuf?.let { ByteBuffer.wrap(it).order(ByteOrder.LITTLE_ENDIAN) }

                    for (i in 0 until methodCount) {
                        if (methodMatches.length() >= maxHits) break
                        val base = i * methodStride
                        if (base + methodStride > mBuf.size) break
                        val nameIdx = bb.getInt(base)
                        val mName = readStringAt(strTable, nameIdx)
                        if (mName.isNotEmpty() && mName.lowercase().contains(q)) {
                            val token = if (hdr.version >= 29) bb.getInt(base + 20) else bb.getInt(base + 24)
                            val paramCount = if (hdr.version >= 29) bb.getShort(base + 30).toInt() else bb.getShort(base + 38).toInt()

                            val declaringTypeIdx = if (typeMethodRanges != null) findTypeForMethod(typeMethodRanges, i) else -1
                            val ownerClass = if (declaringTypeIdx >= 0 && tdBb != null) {
                                val tb = declaringTypeIdx * typeStride
                                val cn = readStringAt(strTable, tdBb.getInt(tb))
                                val cns = readStringAt(strTable, tdBb.getInt(tb + 4))
                                if (cns.isEmpty()) cn else "$cns.$cn"
                            } else ""
                            val ownerAsm = if (declaringTypeIdx >= 0) findImageForType(images, declaringTypeIdx)?.name ?: "" else ""

                            val mObj = JSONObject()
                                .put("methodDefIndex", i)
                                .put("assembly", ownerAsm)
                                .put("declaringType", ownerClass)
                                .put("name", mName)
                                .put("token", "0x" + Integer.toHexString(token))
                                .put("paramCount", paramCount)

                            if (soResolver != null && ownerAsm.isNotEmpty() && (token and 0xFF000000.toInt()) == 0x06000000) {
                                val ridIdx = (token and 0x00FFFFFF) - 1
                                val resolved = soResolver.resolveMethod(ownerAsm, ridIdx)
                                if (resolved != null) {
                                    mObj.put("vaddrHex", "0x" + java.lang.Long.toHexString(resolved.first))
                                    mObj.put("fileOffsetHex", "0x" + java.lang.Long.toHexString(resolved.second))
                                }
                            }
                            methodMatches.put(mObj)
                        }
                    }
                }
            } else if (q != null && strTable.isNotEmpty()) {
                // Unity 6 (v32-v39+) still stores NUL-terminated class/method/namespace strings at stringOffset (0x18)
                var pos = 0
                while (pos < strTable.size && stringTableMatches.length() < maxHits) {
                    var end = pos
                    while (end < strTable.size && strTable[end].toInt() != 0) end++
                    if (end > pos) {
                        val s = String(strTable, pos, end - pos, Charsets.UTF_8)
                        if (s.lowercase().contains(q)) {
                            stringTableMatches.put(
                                JSONObject()
                                    .put("stringOffset", pos)
                                    .put("value", if (s.length > 240) s.take(240) + "..." else s)
                            )
                        }
                    }
                    pos = end + 1
                }
            }

            if ((sc == "all" || sc == "strings") && q != null &&
                hdr.stringLiteralOffset > 0 && hdr.stringLiteralSize > 0 &&
                hdr.stringLiteralDataOffset > 0 && hdr.stringLiteralDataSize > 0 &&
                hdr.stringLiteralOffset.toLong() + hdr.stringLiteralSize <= fileLen &&
                hdr.stringLiteralDataOffset.toLong() + hdr.stringLiteralDataSize <= fileLen
            ) {
                val litEntries = ByteArray(hdr.stringLiteralSize.coerceAtMost(16 * 1024 * 1024))
                raf.seek(hdr.stringLiteralOffset.toLong()); raf.readFully(litEntries)
                val litData = ByteArray(hdr.stringLiteralDataSize.coerceAtMost(32 * 1024 * 1024))
                raf.seek(hdr.stringLiteralDataOffset.toLong()); raf.readFully(litData)

                val bb = ByteBuffer.wrap(litEntries).order(ByteOrder.LITTLE_ENDIAN)
                val litCount = litEntries.size / 8
                for (i in 0 until litCount) {
                    if (stringLitMatches.length() >= maxHits) break
                    val len = bb.getInt(i * 8)
                    val dataIdx = bb.getInt(i * 8 + 4)
                    if (len in 1..4096 && dataIdx >= 0 && dataIdx + len <= litData.size) {
                        val s = String(litData, dataIdx, len, Charsets.UTF_8)
                        if (s.lowercase().contains(q)) {
                            stringLitMatches.put(
                                JSONObject().put("literalIndex", i)
                                    .put("value", if (s.length > 240) s.take(240) + "..." else s)
                            )
                        }
                    }
                }
            }

            val result = JSONObject()
                .put("metadataVersion", hdr.version)
                .put("supportedStructTables", isLegacyStructLayout)
                .put("imageCount", images.size)
                .put("typeCount", typeCount)
                .put("methodCount", methodCount)
                .put("fieldCount", fieldCount)
                .put("soMethodResolverActive", soResolver != null)
                .put("resolvedCodeGenModules", soResolver?.moduleCount() ?: 0)
                .put("typeMatches", typeMatches)
                .put("methodMatches", methodMatches)
                .put("stringLiteralMatches", stringLitMatches)
                .put("stringTableMatches", stringTableMatches)

            if (!isLegacyStructLayout) {
                result.put(
                    "warning",
                    "Unity metadata v${hdr.version} (Unity 6) uses variable-width table layouts; fixed TypeDef/MethodDef struct decoding only supports v24-v31. String literal & symbol-string tables remain searchable; use r2_analyze, r2_search, and r2_decompile_c on libil2cpp.so for native functions."
                )
            }
            return result
        }
    }

    private fun parseImages(raf: RandomAccessFile, hdr: MetadataHeader, strTable: ByteArray): List<ImageInfo> {
        if (hdr.imagesOffset <= 0 || hdr.imagesSize <= 0 || hdr.imagesSize % 40 != 0) return emptyList()
        val buf = ByteArray(hdr.imagesSize.coerceAtMost(2 * 1024 * 1024))
        raf.seek(hdr.imagesOffset.toLong()); raf.readFully(buf)
        val bb = ByteBuffer.wrap(buf).order(ByteOrder.LITTLE_ENDIAN)
        val count = buf.size / 40
        val out = ArrayList<ImageInfo>(count)
        for (i in 0 until count) {
            val base = i * 40
            val name = readStringAt(strTable, bb.getInt(base))
            val typeStart = bb.getInt(base + 8)
            val typeCount = bb.getInt(base + 12)
            if (name.isNotEmpty() && typeStart >= 0 && typeCount >= 0) {
                out += ImageInfo(name, typeStart, typeCount)
            }
        }
        return out
    }

    private fun findImageForType(images: List<ImageInfo>, typeIdx: Int): ImageInfo? =
        images.firstOrNull { typeIdx >= it.typeStart && typeIdx < it.typeStart + it.typeCount }

    /**
     * Locates `(methodStart, methodCount)` fields inside TypeDefinition entries by finding the int32+uint16
     * pair whose ranges monotonically tile `[0..methodCount)` across all types.
     */
    private fun detectTypeMethodRanges(
        tdBuf: ByteArray,
        stride: Int,
        typeCount: Int,
        totalMethods: Int
    ): IntArray? {
        val bb = ByteBuffer.wrap(tdBuf).order(ByteOrder.LITTLE_ENDIAN)
        val sampleTypes = minOf(typeCount, 64)
        for (mStartOff in 32..(stride - 24) step 4) {
            var prevEnd = 0
            var ok = true
            for (t in 0 until sampleTypes) {
                val ms = bb.getInt(t * stride + mStartOff)
                if (ms != -1 && (ms < prevEnd || ms > totalMethods)) {
                    ok = false; break
                }
                if (ms >= 0) prevEnd = ms
            }
            if (!ok || prevEnd == 0) continue

            // Find matching uint16 method_count near end of struct (offsets stride-20..stride-2)
            for (cntOff in (stride - 20)..(stride - 2) step 2) {
                if (cntOff < 0) continue
                var expectedNext = 0
                var matched = 0
                var totalChecked = 0
                for (t in 0 until minOf(typeCount, 30)) {
                    val ms = bb.getInt(t * stride + mStartOff)
                    val mc = bb.getShort(t * stride + cntOff).toInt() and 0xFFFF
                    if (ms >= 0 && mc > 0) {
                        totalChecked++
                        if (ms == expectedNext || (t == 0 && ms == 0)) {
                            matched++
                        }
                        expectedNext = ms + mc
                    }
                }
                if (totalChecked >= 4 && matched >= totalChecked - 1 && expectedNext <= totalMethods) {
                    val ranges = IntArray(typeCount * 2)
                    for (t in 0 until typeCount) {
                        ranges[t * 2] = bb.getInt(t * stride + mStartOff)
                        ranges[t * 2 + 1] = bb.getShort(t * stride + cntOff).toInt() and 0xFFFF
                    }
                    return ranges
                }
            }
        }
        return null
    }

    private fun findTypeForMethod(ranges: IntArray, methodIdx: Int): Int {
        val count = ranges.size / 2
        for (t in 0 until count) {
            val s = ranges[t * 2]
            val c = ranges[t * 2 + 1]
            if (s >= 0 && methodIdx >= s && methodIdx < s + c) return t
        }
        return -1
    }

    private class Arm64CodeGenResolver(
        private val soFile: File,
        private val elfInfo: ElfPatcher.ElfInfo,
        private val relocMap: HashMap<Long, Long>,
        private val modules: Map<String, ModulePointers>
    ) {
        fun moduleCount(): Int = modules.size

        fun resolveMethod(imageName: String, ridIdx: Int): Pair<Long, Long>? {
            val mod = modules[imageName] ?: return null
            if (ridIdx < 0 || ridIdx >= mod.methodCount) return null
            val slotVaddr = mod.pointersVaddr + ridIdx.toLong() * 8L
            val ptrVa = readRelocatedPtr(slotVaddr) ?: return null
            if (ptrVa == 0L) return null
            val fOff = ElfPatcher.vaddrToFileOffset(soFile, ptrVa) ?: return null
            return ptrVa to fOff
        }

        private fun readRelocatedPtr(vaddr: Long): Long? {
            relocMap[vaddr]?.let { return it }
            val off = ElfPatcher.vaddrToFileOffset(soFile, vaddr) ?: return null
            if (off < 0 || off + 8 > soFile.length()) return null
            RandomAccessFile(soFile, "r").use { raf ->
                raf.seek(off)
                val b = ByteArray(8)
                raf.readFully(b)
                return ByteBuffer.wrap(b).order(ByteOrder.LITTLE_ENDIAN).long
            }
        }
    }

    private fun buildArm64CodeGenResolver(soFile: File, imageNames: List<String>): Arm64CodeGenResolver? {
        val info = ElfPatcher.inspectElf(soFile) ?: return null
        if (!info.is64 || info.abi != "arm64-v8a") return null

        val execLoads = info.loads.filter { (it.flags and 1L) != 0L }
        if (execLoads.isEmpty()) return null
        fun isExecVa(va: Long): Boolean = execLoads.any { va >= it.vaddr && va < it.vaddr + it.memsz }

        // 1. Parse .rela.dyn (R_AARCH64_RELATIVE) so relocated pointers inside .data.rel.ro resolve accurately
        val relocMap = HashMap<Long, Long>(65536)
        RandomAccessFile(soFile, "r").use { raf ->
            for (sec in info.sections.filter { it.type == SHT_RELA && it.size > 0 && it.size <= 64 * 1024 * 1024 }) {
                val buf = ByteArray(sec.size.toInt())
                raf.seek(sec.offset); raf.readFully(buf)
                val bb = ByteBuffer.wrap(buf).order(ByteOrder.LITTLE_ENDIAN)
                val count = buf.size / 24
                for (i in 0 until count) {
                    val base = i * 24
                    val rOff = bb.getLong(base)
                    val rInfo = bb.getLong(base + 8)
                    val rAddend = bb.getLong(base + 16)
                    if ((rInfo and 0xFFFFFFFFL) == R_AARCH64_RELATIVE) {
                        relocMap[rOff] = rAddend
                    }
                }
            }
        }

        // 2. Find ASCII C-strings of Unity image names inside .rodata
        val rodata = info.sections.firstOrNull { it.name == ".rodata" && it.size in 1..(64 * 1024 * 1024) } ?: return null
        val roBytes = ByteArray(rodata.size.toInt())
        RandomAccessFile(soFile, "r").use { raf ->
            raf.seek(rodata.offset); raf.readFully(roBytes)
        }
        val strVaToName = HashMap<Long, String>()
        val targetImgs = imageNames.filter { it.endsWith(".dll", ignoreCase = true) }.toSet()
        var pos = 0
        while (pos < roBytes.size) {
            if (roBytes[pos].toInt() == 0) { pos++; continue }
            var end = pos
            while (end < roBytes.size && roBytes[end].toInt() != 0 && end - pos < 128) end++
            if (end < roBytes.size && roBytes[end].toInt() == 0) {
                val len = end - pos
                if (len in 5..120) {
                    val s = String(roBytes, pos, len, Charsets.US_ASCII)
                    if (s in targetImgs) {
                        strVaToName[rodata.addr + pos] = s
                    }
                }
            }
            pos = end + 1
        }
        if (strVaToName.isEmpty()) return null

        // 3. Scan RW data sections (.data.rel.ro, .data) for Il2CppCodeGenModule structs:
        //    +0x00 moduleName*, +0x08 methodPointerCount (u32), +0x10 methodPointers*
        val dataSecs = info.sections.filter {
            (it.name == ".data.rel.ro" || it.name == ".data") && it.size in 24..(32 * 1024 * 1024)
        }
        val modules = HashMap<String, ModulePointers>()
        RandomAccessFile(soFile, "r").use { raf ->
            fun readPtrAtVa(va: Long, secBuf: ByteArray, secAddr: Long): Long {
                relocMap[va]?.let { return it }
                val rel = (va - secAddr).toInt()
                if (rel in 0..(secBuf.size - 8)) {
                    return ByteBuffer.wrap(secBuf, rel, 8).order(ByteOrder.LITTLE_ENDIAN).long
                }
                val fOff = ElfPatcher.vaddrToFileOffset(soFile, va) ?: return 0L
                if (fOff < 0 || fOff + 8 > raf.length()) return 0L
                raf.seek(fOff)
                val b = ByteArray(8); raf.readFully(b)
                return ByteBuffer.wrap(b).order(ByteOrder.LITTLE_ENDIAN).long
            }

            for (sec in dataSecs) {
                val buf = ByteArray(sec.size.toInt())
                raf.seek(sec.offset); raf.readFully(buf)
                val bb = ByteBuffer.wrap(buf).order(ByteOrder.LITTLE_ENDIAN)
                var off = 0
                while (off + 24 <= buf.size) {
                    val va = sec.addr + off
                    val namePtr = relocMap[va] ?: bb.getLong(off)
                    val imgName = strVaToName[namePtr]
                    if (imgName != null && imgName !in modules) {
                        val mCount = bb.getInt(off + 8)
                        val mPtrsVa = relocMap[va + 16] ?: bb.getLong(off + 16)
                        if (mCount in 1..500_000 && mPtrsVa > 0) {
                            // Verify at least one of the first 12 method pointers lands inside executable PT_LOAD
                            var validExecPtrs = 0
                            for (k in 0 until minOf(12, mCount)) {
                                val p = readPtrAtVa(mPtrsVa + k * 8L, buf, sec.addr)
                                if (p != 0L && isExecVa(p)) validExecPtrs++
                            }
                            if (validExecPtrs > 0) {
                                modules[imgName] = ModulePointers(imgName, mCount, mPtrsVa)
                            }
                        }
                    }
                    off += 8
                }
            }
        }
        return if (modules.isNotEmpty()) Arm64CodeGenResolver(soFile, info, relocMap, modules) else null
    }
}
